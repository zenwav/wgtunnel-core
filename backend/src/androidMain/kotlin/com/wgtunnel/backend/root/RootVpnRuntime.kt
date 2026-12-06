package com.wgtunnel.backend.root

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Process
import android.os.SystemClock
import androidx.annotation.RequiresApi
import co.touchlab.kermit.Logger
import com.wgtunnel.backend.SocketProtector
import com.wgtunnel.backend.Tunnel
import com.wgtunnel.backend.WireGuardTunnelEngine
import com.wgtunnel.backend.dns.UnderlayDnsBridge
import com.wgtunnel.backend.exception.BackendException
import com.wgtunnel.backend.model.dns.TunnelDnsConfig
import com.wgtunnel.backend.model.network.DnsConfig
import com.wgtunnel.backend.model.network.InetNetwork
import com.wgtunnel.backend.service.RuntimeManager
import com.wgtunnel.backend.service.VpnRuntime
import com.wgtunnel.backend.util.NetworkUtils
import com.wgtunnel.parser.Config
import java.io.IOException
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread
import kotlin.coroutines.cancellation.CancellationException
import kotlin.random.Random
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Supplies the engine's TUN without Android's VPN slot: root creates the TUN, registers it with
 * netd as a VPN network for the tunnelled apps' uids, and keeps their routing and DNS on it. The
 * engine's own sockets are protected through a never-started [android.net.VpnService], which works
 * once root has granted this uid `ndc network protect allow`.
 *
 * Holds at most one session. Creating, tearing down and cleaning up run one at a time under [lock];
 * [bypass] runs on the engine's threads and never takes it.
 */
internal class RootVpnRuntime private constructor(private val context: Context) :
    VpnRuntime, SocketProtector {

    private val log = Logger.withTag("RootVpnRuntime")
    private val shell = RootShell()
    private val tunFactory = RootTunFactory(context, shell)
    private val store = RootSessionStore(context)
    private val lock = Mutex()
    private val ownUid = Process.myUid()

    // Never started: protect() only asks netd, which allows it once root has granted this uid.
    private val protector = android.net.VpnService()
    // Held for every protect grant and never together with [lock]: bypass() runs on engine
    // threads while [lock] may be held for a whole start.
    private val protectLock = Any()
    // When a grant last failed to make protect() work. Guarded by [protectLock].
    private var lastUnhelpfulGrant = -PROTECT_GRANT_INTERVAL_MS
    @Volatile private var vpnWatch: ConnectivityManager.NetworkCallback? = null
    private val protectFailureLogged = AtomicBoolean(false)

    @Volatile private var session: Session? = null

    /** Whether a root network is up or being set up. */
    val hasSession: Boolean
        get() = session != null

    /**
     * Whether root is available, asking the root manager if needed. Blocks; not for the UI thread.
     */
    fun requestRoot(): Boolean = shell.isRoot()

    override suspend fun createTunInterface(
        tunnel: Tunnel,
        config: Config,
        fakeDns: Boolean,
        extraRoutes: List<String>,
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            throw BackendException.InternalError("Root mode needs Android 12 or newer")
        }
        withContext(Dispatchers.IO) {
            lock.withLock {
                try {
                    createLocked(tunnel, config, fakeDns, extraRoutes)
                } catch (t: Throwable) {
                    // Blocking and never suspends, so a cancelled start is still undone in full.
                    teardownLocked()
                    throw when (t) {
                        is CancellationException,
                        is BackendException,
                        is Error -> t
                        else ->
                            BackendException.InternalError(
                                t.message ?: "Root VPN setup failed: ${t.javaClass.simpleName}",
                            )
                    }
                }
            }
        }
    }

    // The engine owns the dup; the session keeps its copy so the TUN lives through bounces.
    override fun detachVpnTunnelFd(): Int? = session?.tun?.pfd?.dup()?.detachFd()

    override fun startHevSocks5Bridge(port: Int, password: String) {
        throw BackendException.InternalError("Lockdown is not supported in root mode")
    }

    override fun stopHevSocks5Bridge() = Unit

    override fun bypass(fd: Int): Int =
        try {
            if (protector.protect(fd)) {
                1
            } else {
                // Android takes the grant back when another VPN app is prepared after us.
                if (protectAfterGrant(fd)) {
                    1
                } else {
                    if (protectFailureLogged.compareAndSet(false, true)) {
                        log.e { "Could not protect fd=$fd from the VPN networks" }
                    }
                    0
                }
            }
        } catch (e: Exception) {
            log.e(e) { "Failed to protect fd=$fd" }
            0
        }

    /** Removes the current root network, if any. Safe to call again and after a failed start. */
    suspend fun teardown() {
        withContext(NonCancellable + Dispatchers.IO) { lock.withLock { teardownLocked() } }
    }

    /**
     * Cleans up the network a dead process left behind, as recorded in the session file. Does
     * nothing, and never asks for root, when there is no session file.
     */
    suspend fun cleanupStale() {
        withContext(Dispatchers.IO) { lock.withLock { cleanupStaleLocked() } }
    }

    @RequiresApi(Build.VERSION_CODES.S)
    private suspend fun createLocked(
        tunnel: Tunnel,
        config: Config,
        fakeDns: Boolean,
        extraRoutes: List<String>,
    ) {
        // 1. One session at a time, and nothing left over from a dead process.
        teardownLocked()
        cleanupStaleLocked()
        sweepOrphansLocked()
        val plan = plan(tunnel, config, fakeDns, extraRoutes)

        // 2. Before the engine bootstraps: peer DoH resolution already uses protected sockets.
        runOrThrow(RootCommands.protectAllow(ownUid))
        watchVpnNetworks()

        // 3. A link with our name would make the helper's TUNSETIFF attach to it.
        runOrThrow(deleteLinkIfPresent(plan.ifName))

        // 4. If we die, the helper's watchdog runs this session's own cleanup script, which does
        // not exist until the session is saved. Earlier sessions' files were handled in step 1.
        store.delete()
        val id = UUID.randomUUID().toString()
        val scriptFile = checkNotNull(store.cleanupScriptFile(id)) { "Invalid session id $id" }
        val current = Session(plan.ifName, tunFactory.create(plan.ifName, scriptFile.absolutePath))
        session = current
        protectFailureLogged.set(false)

        // 5. Once the session and its script are saved, a crash is cleaned up by the watchdog.
        val netId = createNetwork()
        val created = RootSession(netId, plan.ifName, ownUid, store.bootId(), id = id)
        current.record = created
        persist(created)

        // 6. A network left by a crash can still hold our interface name.
        runOrThrow(RootCommands.linkUp(plan.ifName, plan.mtu))
        val added = shell.run(RootCommands.interfaceAdd(netId, plan.ifName))
        if (!added.isSuccess) {
            releaseInterface(plan.ifName, netId)
            runOrThrow(RootCommands.interfaceAdd(netId, plan.ifName))
        }

        // 7-14. Addresses, routes, family blocking, DNS, the DNS capture table and the priority
        // rules, and only then the users, so no app ever joins a half-configured network. The
        // session records the rules and the table before any of them exist.
        val full =
            created.copy(
                uidRanges = plan.routingRanges,
                dnsCaptureRanges = plan.dnsCaptureRanges,
                dnsTable = if (plan.dnsCaptureRanges.isEmpty()) null else RootCommands.DNS_TABLE,
            )
        current.record = full
        persist(full)
        val helperPath =
            try {
                RootHelperBinary.path(context)
            } catch (e: IOException) {
                throw BackendException.InternalError("Root helper unavailable: ${e.message}")
            }
        shell.runAll(RootCommands.networkSetup(plan.setup(netId, helperPath)))?.let {
            throw failure(it)
        }

        // FakeDNS binds its upstream sockets into the tunnel through this handle.
        UnderlayDnsBridge.setRootVpnNetwork(
            Network.fromNetworkHandle((netId.toLong() shl 32) or NETWORK_HANDLE_MAGIC),
        )
        log.i {
            "Root VPN network $netId up on ${plan.ifName}: ${plan.routingRanges.size} uid ranges, " +
                "${plan.dnsCaptureRanges.size} DNS capture ranges"
        }
    }

    private fun plan(
        tunnel: Tunnel,
        config: Config,
        fakeDns: Boolean,
        extraRoutes: List<String>,
    ): Plan {
        val iface = config.`interface`
        val ifName = WireGuardTunnelEngine.WGT_INTERFACE_PREFIX + tunnel.id
        if (!RootArgs.isValidInterfaceName(ifName)) {
            throw BackendException.InternalError("Invalid interface name: $ifName")
        }

        val addresses =
            iface.address
                .orEmpty()
                .split(",")
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .mapNotNull { raw ->
                    val address = RootArgs.canonicalNetwork(raw)
                    if (address == null) log.w { "Dropped address $raw: not an IP network" }
                    address
                }
                .distinct()

        // A route that cannot be added would send that traffic around the tunnel, so it fails the
        // start instead, as an unparseable route does in VPN mode.
        val configRoutes =
            (config.peers.flatMap { it.allowedIPs.orEmpty().split(",") } + extraRoutes)
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .map { raw ->
                    RootArgs.canonicalNetwork(raw)
                        ?: throw BackendException.InternalError("Invalid route: $raw")
                }

        // A family is the tunnel's when it has an address or a route in it.
        val hasIpv4 = addresses.any { it.isIpv4 } || configRoutes.any { it.isIpv4 }
        val hasIpv6 = addresses.any { it.isIpv6 } || configRoutes.any { it.isIpv6 }
        val killSwitchRouting = configRoutes.any { it.prefixLength == 0 } && config.peers.size == 1

        val fakeDnsServers = buildList {
            if (fakeDns && hasIpv4) add(TunnelDnsConfig.FAKE_DNS_V4)
            if (fakeDns && hasIpv6) add(TunnelDnsConfig.FAKE_DNS_V6)
        }
        val fakeDnsRoutes = buildList {
            if (fakeDns && hasIpv4) add(hostNetwork("${TunnelDnsConfig.FAKE_DNS_V4}/32"))
            if (fakeDns && hasIpv6) add(hostNetwork("${TunnelDnsConfig.FAKE_DNS_V6}/128"))
        }

        val configDns = iface.dns?.let(NetworkUtils::parseDns) ?: DnsConfig()
        val dnsServers =
            if (fakeDns) fakeDnsServers
            else
                configDns.dnsServers.mapNotNull { raw ->
                    // Re-serialised from the parsed address, like every other root argument.
                    val server = RootArgs.canonicalNetwork(raw)
                    val allowed =
                        server != null && ((server.isIpv6 && hasIpv6) || (server.isIpv4 && hasIpv4))
                    if (!allowed) {
                        log.w {
                            "Dropped DNS server $raw: not an address, or IP family not allowed " +
                                "by interface/routes"
                        }
                    }
                    server?.hostAddress?.takeIf { allowed }
                }
        val searchDomains =
            configDns.searchDomains.filter { domain ->
                RootArgs.isValidSearchDomain(domain).also { valid ->
                    if (!valid) log.w { "Dropped search domain $domain: not a hostname" }
                }
            }

        // Both lists set is not a valid config; it is read as an include list.
        val included = iface.includedApplications.orEmpty()
        val excluded = iface.excludedApplications.orEmpty()
        val (selection, packages) =
            when {
                included.isNotEmpty() -> AppSelection.INCLUDE to included
                excluded.isNotEmpty() -> AppSelection.EXCLUDE to excluded
                else -> AppSelection.ALL to emptyList()
            }
        val userId = ownUid / UidRanges.PER_USER_RANGE
        val withSdkSandbox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
        val routingRanges =
            UidRanges.tunnelRanges(
                userId = userId,
                selection = selection,
                appUids = UidRanges.uidsFor(packages.distinct(), ::uidOf),
                ownUid = ownUid,
                ownUidInside = fakeDns,
                withSdkSandbox = withSdkSandbox,
            )
        val captureDns =
            fakeDns && (configDns.dnsServers.isNotEmpty() || fakeDnsServers.isNotEmpty())
        val dnsCaptureRanges =
            if (captureDns) {
                UidRanges.dnsCaptureRanges(
                    tunnelRanges = routingRanges,
                    userId = userId,
                    // Apps the user picked are captured even when they ship a VPN of their own,
                    // such as a browser with one built in. Otherwise VPN apps stay out, so the
                    // other VPN's own lookups are not pulled into WireGuard.
                    excludedUids =
                        (if (selection == AppSelection.INCLUDE) emptySet() else vpnAppUids()) +
                            ownUid,
                    withSdkSandbox = withSdkSandbox,
                )
            } else {
                emptyList()
            }

        return Plan(
            ifName = ifName,
            mtu = iface.mtu ?: RuntimeManager.DEFAULT_MTU,
            addresses = addresses,
            routes = (configRoutes + fakeDnsRoutes).distinct(),
            blockIpv4 = killSwitchRouting && !hasIpv4,
            blockIpv6 = killSwitchRouting && !hasIpv6,
            dnsServers = dnsServers,
            searchDomains = searchDomains,
            routingRanges = routingRanges,
            dnsCaptureRanges = dnsCaptureRanges,
        )
    }

    // Picks a netId no rule uses yet. netd refuses one that is taken, so a failed create is
    // retried with another number.
    private fun createNetwork(): Int {
        val taken = HashSet(RootRules.netIdsInUse(readRules().orEmpty()))
        var last: RootShellResult? = null
        repeat(NETWORK_CREATE_ATTEMPTS) {
            var netId: Int
            do {
                netId = Random.nextInt(RootCommands.NET_ID_MIN, RootCommands.NET_ID_MAX + 1)
            } while (!taken.add(netId))
            val result = shell.run(RootCommands.networkCreate(netId))
            if (result.isSuccess) return netId
            last = result
        }
        throw failure(checkNotNull(last))
    }

    // netd gives an interface name to one network only. A network that still holds ours was left
    // by a crash: its rules look up our interface, and its netId is in our range (only WG Tunnel
    // names interfaces wgtun*). The session file that described it was handled before the TUN was
    // created, so it is found the way the stale cleanup checks ownership, through its rules.
    private fun releaseInterface(ifName: String, ownNetId: Int) {
        val rules = readRules() ?: return
        RootRules.netIdsRoutingThrough(rules, ifName)
            .filter { it in RootCommands.NET_ID_MIN..RootCommands.NET_ID_MAX && it != ownNetId }
            .forEach { netId ->
                log.w { "Destroying stale root VPN network $netId that still holds $ifName" }
                runBestEffort(RootCommands.teardown(RootSession(netId, ifName, ownUid, "")))
            }
    }

    // Handle, rules and table, network, watchdog, fd, files. The watchdog is told `done` only once
    // netd has forgotten the network: if we die before that, it runs the cleanup script, which
    // repeats the teardown (every step of it is safe to repeat). Each step is best effort. Without
    // a session there is nothing to do.
    private fun teardownLocked() {
        stopWatchingVpnNetworks()
        val current = session ?: return
        session = null
        val record = current.record
        log.i { "Tearing down root VPN network ${record?.netId ?: "(none)"} on ${current.ifName}" }

        try {
            UnderlayDnsBridge.setRootVpnNetwork(null)
        } catch (t: Throwable) {
            log.w(t) { "Could not clear the VPN network handle" }
        }

        var destroyed = true
        if (record != null) {
            destroyed =
                try {
                    runBestEffort(RootCommands.teardown(record))
                } catch (e: IllegalArgumentException) {
                    log.e(e) { "Cannot tear down root VPN network ${record.netId}" }
                    true
                }
        }

        current.tun.release(deliberate = true)
        try {
            current.tun.pfd.close()
        } catch (e: IOException) {
            log.w(e) { "Could not close the root TUN" }
        }

        // If the network survived, the session file lets the next stale cleanup try again. The
        // script goes either way: the watchdog was told `done` and never runs it, and the next
        // stale cleanup would otherwise wait for it to finish.
        if (destroyed) {
            store.delete()
        } else {
            store.deleteCleanupScripts()
            log.w {
                "Root VPN network ${record?.netId} was not destroyed; kept for a later cleanup"
            }
        }
    }

    private suspend fun cleanupStaleLocked() {
        // While a session is up, the session file is that session's.
        if (session != null) return
        if (!store.sessionFile.exists()) {
            store.deleteCleanupScripts()
            return
        }

        val stale = store.read()
        if (stale == null) {
            log.w { "Discarding an unreadable root VPN session file" }
            store.delete()
            return
        }
        val commands =
            try {
                require(RootArgs.isValidInterfaceName(stale.ifName)) {
                    "Invalid interface name: ${stale.ifName}"
                }
                RootCommands.teardown(stale)
            } catch (e: IllegalArgumentException) {
                log.w(e) { "Discarding a corrupt root VPN session" }
                store.delete()
                return
            }
        if (stale.uid != ownUid) {
            log.w { "Root VPN session was written by uid ${stale.uid}, not $ownUid" }
        }

        // netd forgets everything at reboot. An unknown boot id proves nothing either way, so then
        // only the ownership check below decides.
        val bootId = store.bootId()
        if (
            stale.bootId != UNKNOWN_BOOT_ID && bootId != UNKNOWN_BOOT_ID && stale.bootId != bootId
        ) {
            log.i { "Root VPN session ${stale.netId} is from an earlier boot; discarding it" }
            store.delete()
            return
        }

        val keep = tearDownStale(stale, commands)
        // The dead process's watchdog may be running this session's script right now. Its rule
        // deletes, table flush and file deletes would hit the session about to be set up, so it
        // gets time to finish (it deletes itself last) before anything new exists.
        awaitCleanupScript(stale.id)
        if (keep) store.deleteCleanupScripts() else store.delete()
    }

    // Tears down the network [stale] describes. True when its session file must be kept for a later
    // try.
    private fun tearDownStale(stale: RootSession, commands: List<String>): Boolean {
        val rules = readRules()
        if (rules == null) {
            log.w { "Cannot read ip rules; keeping root VPN session ${stale.netId} for later" }
            return true
        }

        // The netId may since have gone to a network that is not ours. Our rule priorities and DNS
        // table are only ever ours, so those go either way.
        if (!RootRules.routesThrough(rules, stale.netId, stale.ifName)) {
            log.w {
                "Stale root VPN network ${stale.netId} no longer routes through ${stale.ifName}; " +
                    "removing only our rules"
            }
            runBestEffort(commands.dropLast(1))
            return false
        }

        log.i { "Cleaning up stale root VPN network ${stale.netId} on ${stale.ifName}" }
        val destroyed = runBestEffort(commands)
        shell.run(deleteLinkIfPresent(stale.ifName))
        if (!destroyed) {
            log.w { "Stale root VPN network ${stale.netId} was not destroyed; kept for later" }
        }
        return !destroyed
    }

    // Waits until the cleanup script of the session [id] is gone, polling, for at most
    // STALE_SCRIPT_WAIT_MS. Sessions from before ids existed have no script of their own.
    private suspend fun awaitCleanupScript(id: String) {
        val script = store.cleanupScriptFile(id) ?: return
        val finished =
            withTimeoutOrNull(STALE_SCRIPT_WAIT_MS) {
                while (script.exists()) delay(STALE_SCRIPT_POLL_MS)
            }
        if (finished == null) {
            log.w { "Cleanup script ${script.name} still there after $STALE_SCRIPT_WAIT_MS ms" }
        }
    }

    // What a dead process can leave behind with no session file to describe it: rules at our
    // priorities, routes in the DNS table, and networks that still route through one of our
    // interfaces (only WG Tunnel names interfaces wgtun*). Only while no session is up: then
    // none of it is anyone's. Best effort, and skipped without root rather than asking for it
    // once per command.
    private fun sweepOrphansLocked() {
        if (session != null || !shell.isRoot()) return
        runBestEffort(RootCommands.orphanSweep())
        val rules = readRules() ?: return
        RootRules.netIdsRoutingThroughPrefix(rules, WireGuardTunnelEngine.WGT_INTERFACE_PREFIX)
            .forEach { netId ->
                log.w { "Destroying orphaned root VPN network $netId" }
                shell.run(RootCommands.networkDestroy(netId))
            }
    }

    // One thread grants while the others wait, then each tries again. A grant that did not help
    // (root gone, say) is not repeated for a while, so a failing su does not run for every socket.
    private fun protectAfterGrant(fd: Int): Boolean =
        synchronized(protectLock) {
            if (protector.protect(fd)) return true
            if (grantCoolingDown()) return false
            log.w { "protect() was refused; granting it again" }
            shell.run(RootCommands.protectAllow(ownUid))
            // Timed after su returns, so a slow su still gets the whole pause
            protector.protect(fd).also {
                if (!it) lastUnhelpfulGrant = SystemClock.elapsedRealtime()
            }
        }

    // Caller holds [protectLock].
    private fun grantCoolingDown(): Boolean =
        SystemClock.elapsedRealtime() - lastUnhelpfulGrant < PROTECT_GRANT_INTERVAL_MS

    // Android also takes the grant back when another VPN app is prepared while this one is its last
    // prepared VPN app (Vpn.prepareInternal). Local and System DNS lookups never pass through
    // bypass(), so the grant is renewed whenever a VPN network appears or goes away. A VPN app that
    // is prepared but never connects is only noticed at the next protected socket.
    @RequiresApi(Build.VERSION_CODES.S)
    private fun watchVpnNetworks() {
        if (vpnWatch != null) return
        val callback =
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = grantProtectInBackground()

                override fun onLost(network: Network) = grantProtectInBackground()
            }
        fun request(otherUids: Boolean) =
            NetworkRequest.Builder()
                .clearCapabilities()
                .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                .apply { if (otherUids) setIncludeOtherUidNetworks(true) }
                .build()
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        try {
            try {
                connectivity.registerNetworkCallback(request(otherUids = true), callback)
            } catch (e: SecurityException) {
                // Some builds refuse other uids' networks; the VPNs that cover us still show.
                connectivity.registerNetworkCallback(request(otherUids = false), callback)
            }
            vpnWatch = callback
        } catch (e: RuntimeException) {
            log.w(e) { "Cannot watch VPN networks; protect is granted again only when refused" }
        }
    }

    // Off the callback thread: su can take a while. Runs while the watch is registered, which
    // covers a VPN that connects while the session is still starting.
    private fun grantProtectInBackground() {
        thread(name = "root-protect-grant") {
            synchronized(protectLock) {
                if (vpnWatch == null || grantCoolingDown()) return@thread
                log.i { "A VPN network changed; granting protect again" }
                if (!shell.run(RootCommands.protectAllow(ownUid)).isSuccess) {
                    lastUnhelpfulGrant = SystemClock.elapsedRealtime()
                }
            }
        }
    }

    private fun stopWatchingVpnNetworks() {
        val callback = vpnWatch ?: return
        vpnWatch = null
        try {
            context
                .getSystemService(ConnectivityManager::class.java)
                .unregisterNetworkCallback(callback)
        } catch (_: IllegalArgumentException) {
            // Already unregistered.
        }
    }

    // The rules of both families, or null when neither could be read.
    private fun readRules(): List<String>? {
        val results = listOf(shell.run(IP_RULES), shell.run(IP6_RULES)).filter { it.isSuccess }
        return if (results.isEmpty()) null else results.flatMap { it.out }
    }

    @Suppress("DEPRECATION")
    private fun uidOf(packageName: String): Int? =
        try {
            context.packageManager.getPackageUid(packageName, 0)
        } catch (e: Exception) {
            log.w { "Skipped $packageName: not installed" }
            null
        }

    // Apps that can hold the VPN slot. Their sockets must not be caught by the DNS capture rule.
    @Suppress("DEPRECATION")
    private fun vpnAppUids(): Set<Int> =
        try {
            context.packageManager
                .queryIntentServices(Intent(android.net.VpnService.SERVICE_INTERFACE), 0)
                .mapNotNullTo(HashSet()) { it.serviceInfo?.applicationInfo?.uid }
        } catch (e: RuntimeException) {
            log.w(e) { "Could not list VPN apps" }
            emptySet()
        }

    private fun persist(record: RootSession) {
        try {
            store.write(record)
            store.writeCleanupScript(record)
        } catch (e: IOException) {
            throw BackendException.InternalError("Cannot save the root VPN session: ${e.message}")
        }
    }

    private fun runOrThrow(command: String) {
        val result = shell.run(command)
        if (!result.isSuccess) throw failure(result)
    }

    // Runs every command whatever happens to the others; true when the last one succeeded.
    private fun runBestEffort(commands: List<String>): Boolean {
        var last = true
        for (command in commands) last = shell.run(command).isSuccess
        return last
    }

    private fun failure(result: RootShellResult) =
        BackendException.InternalError(
            "${result.command}: " + result.output.ifBlank { "exit code ${result.code}" },
        )

    private fun hostNetwork(cidr: String): InetNetwork =
        checkNotNull(RootArgs.canonicalNetwork(cidr)) { "Not a network: $cidr" }

    private fun deleteLinkIfPresent(ifName: String): String {
        require(RootArgs.isValidInterfaceName(ifName)) { "Invalid interface name: $ifName" }
        val dev = RootArgs.quote(ifName)
        return "if ip link show dev $dev >/dev/null 2>&1; then ip link del dev $dev; fi"
    }

    // The TUN is held for the session's whole life: dropping it would let its watchdog
    // connection be collected and closed, and the helper would run the cleanup script.
    private class Session(val ifName: String, val tun: RootTun) {
        @Volatile var record: RootSession? = null
    }

    private class Plan(
        val ifName: String,
        val mtu: Int,
        val addresses: List<InetNetwork>,
        val routes: List<InetNetwork>,
        val blockIpv4: Boolean,
        val blockIpv6: Boolean,
        val dnsServers: List<String>,
        val searchDomains: List<String>,
        val routingRanges: List<UidRange>,
        val dnsCaptureRanges: List<UidRange>,
    ) {
        fun setup(netId: Int, helperPath: String) =
            NetworkSetup(
                netId = netId,
                ifName = ifName,
                addresses = addresses,
                routes = routes,
                blockIpv4 = blockIpv4,
                blockIpv6 = blockIpv6,
                dnsServers = dnsServers,
                searchDomains = searchDomains,
                helperPath = helperPath,
                routingRanges = routingRanges,
                dnsCaptureRanges = dnsCaptureRanges,
            )
    }

    companion object {
        private const val NETWORK_CREATE_ATTEMPTS = 5
        private const val NETWORK_HANDLE_MAGIC = 0xcafed00dL
        private const val PROTECT_GRANT_INTERVAL_MS = 10_000L
        private const val STALE_SCRIPT_WAIT_MS = 5_000L
        private const val STALE_SCRIPT_POLL_MS = 150L
        private const val UNKNOWN_BOOT_ID = "unknown"
        private const val IP_RULES = "ip rule show"
        private const val IP6_RULES = "ip -6 rule show"

        @Volatile private var instance: RootVpnRuntime? = null

        fun get(context: Context): RootVpnRuntime =
            instance
                ?: synchronized(this) {
                    instance ?: RootVpnRuntime(context.applicationContext).also { instance = it }
                }
    }
}
