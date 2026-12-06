package com.wgtunnel.backend.root

import com.wgtunnel.backend.model.network.InetNetwork

/** Everything [RootCommands.networkSetup] needs to build the commands for one root network. */
data class NetworkSetup(
    val netId: Int,
    val ifName: String,
    val addresses: List<InetNetwork>,
    val routes: List<InetNetwork>,
    val blockIpv4: Boolean,
    val blockIpv6: Boolean,
    val dnsServers: List<String>,
    val searchDomains: List<String>,
    val helperPath: String,
    val routingRanges: List<UidRange>,
    val dnsCaptureRanges: List<UidRange>,
)

/**
 * Shell command builders for a root VPN network. Each returns one command line, or a list of them
 * in the order they must run. Every interpolated string goes through [RootArgs.quote] and interface
 * names are validated first.
 */
object RootCommands {
    const val ROUTING_RULE_PRIORITY = 12999
    const val DNS_RULE_PRIORITY = 12998
    const val DNS_TABLE = 31950
    const val NET_ID_MIN = 4096
    const val NET_ID_MAX = 64511
    const val USERS_PER_COMMAND = 18

    private const val ROUTING_RULE_SELECTOR = "fwmark 0x0/0x20000 iif lo"
    private const val DNS_RULE_SELECTOR = "fwmark 0x20000/0x20000 iif lo"
    private val IP_COMMANDS = listOf("ip", "ip -6")

    /**
     * Whether an `ndc` command succeeded, judged by its stdout [out]. `ndc` exits 0 whatever
     * happens and reports a failure only as its reply line (`400 0 ... failed (File exists)`), so
     * it succeeded only when the last non-empty line is a `200` reply.
     */
    fun isNdcOk(out: List<String>): Boolean =
        out.lastOrNull { it.isNotBlank() }?.trimStart()?.startsWith("200 ") == true

    /**
     * Whether [command] destroyed a network netd no longer has, judged by its stdout [out]. The
     * network is gone, as asked: the cleanup script and a restarted app can race to destroy it.
     */
    fun isAlreadyDestroyed(command: String, out: List<String>): Boolean =
        command.startsWith("ndc network destroy ") &&
            out.lastOrNull { it.isNotBlank() }
                ?.trimEnd()
                ?.endsWith("(Machine is not on the network)") == true

    fun protectAllow(uid: Int): String = "ndc network protect allow $uid"

    fun networkCreate(netId: Int): String {
        requireValidNetId(netId)
        return "ndc network create $netId vpn 1"
    }

    fun linkUp(ifName: String, mtu: Int): String {
        requireValid(ifName)
        return "ip link set dev ${RootArgs.quote(ifName)} mtu $mtu up"
    }

    fun interfaceAdd(netId: Int, ifName: String): String {
        requireValidNetId(netId)
        requireValid(ifName)
        return "ndc network interface add $netId ${RootArgs.quote(ifName)}"
    }

    fun networkSetup(setup: NetworkSetup): List<String> {
        val netId = setup.netId
        val ifName = setup.ifName
        requireValidNetId(netId)
        requireValid(ifName)
        val dev = RootArgs.quote(ifName)
        val commands = mutableListOf<String>()

        val needsIpv6 =
            setup.blockIpv6 ||
                setup.dnsCaptureRanges.isNotEmpty() ||
                setup.addresses.any { it.isIpv6 } ||
                setup.routes.any { it.isIpv6 }
        if (needsIpv6) commands += "ndc interface ipv6 $dev enable"

        var firstIpv4 = true
        for (address in setup.addresses) {
            commands +=
                when {
                    address.isIpv6 -> "ip -6 addr add ${RootArgs.quote(address.cidr())} dev $dev"
                    firstIpv4 -> {
                        firstIpv4 = false
                        "ndc interface setcfg $dev ${RootArgs.quote(address.hostAddress)} " +
                            "${address.prefixLength}"
                    }
                    else -> "ip addr add ${RootArgs.quote(address.cidr())} dev $dev"
                }
        }

        for (route in setup.routes) {
            commands += "ndc network route add $netId $dev ${RootArgs.quote(route.cidr())}"
        }
        if (setup.blockIpv4) {
            commands +=
                "ndc network route add $netId $dev ${RootArgs.quote("0.0.0.0/0")} unreachable"
        }
        if (setup.blockIpv6) {
            commands += "ndc network route add $netId $dev ${RootArgs.quote("::/0")} unreachable"
        }

        if (setup.dnsServers.isNotEmpty()) {
            commands +=
                helperDns(
                    setup.helperPath,
                    netId,
                    setup.dnsServers,
                    setup.searchDomains.filter(RootArgs::isValidSearchDomain),
                )
        }

        if (setup.dnsCaptureRanges.isNotEmpty()) {
            commands += "ip route add default dev $dev table $DNS_TABLE"
            commands += "ip -6 route add default dev $dev table $DNS_TABLE"
            for (range in setup.dnsCaptureRanges) {
                for (ip in IP_COMMANDS) {
                    commands +=
                        "$ip rule add pref $DNS_RULE_PRIORITY $DNS_RULE_SELECTOR " +
                            "uidrange ${range.toArg()} lookup $DNS_TABLE"
                }
            }
        }

        for (range in setup.routingRanges) {
            for (ip in IP_COMMANDS) {
                commands +=
                    "$ip rule add pref $ROUTING_RULE_PRIORITY $ROUTING_RULE_SELECTOR " +
                        "uidrange ${range.toArg()} lookup $dev"
            }
        }

        for (batch in setup.routingRanges.chunked(USERS_PER_COMMAND)) {
            commands += "ndc network users add $netId ${batch.joinToString(" ") { it.toArg() }}"
        }
        return commands
    }

    fun helperTun(
        helperPath: String,
        ifName: String,
        socketName: String,
        token: String,
        cleanupScriptPath: String,
    ): String {
        requireValid(ifName)
        return listOf(
                RootArgs.quote(helperPath),
                "tun",
                RootArgs.quote(ifName),
                RootArgs.quote(socketName),
                RootArgs.quote(token),
                RootArgs.quote(cleanupScriptPath),
            )
            .joinToString(" ")
    }

    /**
     * Removes the rules and routes [session] added, then destroys its network. Rule deletions loop
     * because `ip rule del` removes one match per call and a rule can have been added twice.
     *
     * [session] may come from a file at rest, so nothing numeric in it is trusted: the table that
     * gets flushed is always [DNS_TABLE], and a `netId` outside [NET_ID_MIN]..[NET_ID_MAX] is
     * rejected with [IllegalArgumentException] instead of destroying some other network.
     */
    fun teardown(session: RootSession): List<String> {
        requireValidNetId(session.netId)
        val commands = mutableListOf<String>()
        for (range in session.uidRanges) {
            for (ip in IP_COMMANDS) {
                commands +=
                    deleteRule(
                        ip,
                        "pref $ROUTING_RULE_PRIORITY $ROUTING_RULE_SELECTOR uidrange ${range.toArg()}",
                    )
            }
        }
        for (range in session.dnsCaptureRanges) {
            for (ip in IP_COMMANDS) {
                commands +=
                    deleteRule(
                        ip,
                        "pref $DNS_RULE_PRIORITY $DNS_RULE_SELECTOR uidrange ${range.toArg()}",
                    )
            }
        }
        if (session.dnsTable != null) {
            commands += "ip route flush table $DNS_TABLE"
            commands += "ip -6 route flush table $DNS_TABLE"
        }
        commands += "ndc network destroy ${session.netId}"
        return commands
    }

    /**
     * A script the root helper runs when the process dies without cleaning up: the [teardown]
     * commands, then it deletes the session file and itself.
     */
    fun cleanupScript(session: RootSession, sessionFilePath: String, scriptPath: String): String =
        "#!/system/bin/sh\n" +
            teardown(session).joinToString("\n") +
            "\nrm -f ${RootArgs.quote(sessionFilePath)} ${RootArgs.quote(scriptPath)}\n"

    private fun helperDns(
        helperPath: String,
        netId: Int,
        servers: List<String>,
        domains: List<String>,
    ): String =
        "${RootArgs.quote(helperPath)} dns $netId " +
            "${RootArgs.quote(servers.joinToString(","))} ${RootArgs.quote(domains.joinToString(","))}"

    private fun deleteRule(ip: String, selector: String): String =
        "while $ip rule del $selector 2>/dev/null; do :; done"

    private fun InetNetwork.cidr(): String = "$hostAddress/$prefixLength"

    private fun requireValid(ifName: String) =
        require(RootArgs.isValidInterfaceName(ifName)) { "Invalid interface name: $ifName" }

    private fun requireValidNetId(netId: Int) =
        require(netId in NET_ID_MIN..NET_ID_MAX) {
            "netId $netId outside $NET_ID_MIN..$NET_ID_MAX"
        }
}
