package com.wgtunnel.backend.root

/**
 * Reads the output of `ip rule` and `ip -6 rule`, one rule per line.
 *
 * netd keeps a network's netId in the low 16 bits of the fwmark of that network's rules, and puts
 * permission bits above them: `13000: from all fwmark 0xc5ba0/0xcffff lookup wgtun3` and `16000:
 * from all fwmark 0x15ba0/0x1ffff iif lo uidrange 0-0 lookup wgtun3` both belong to netId 0x5ba0.
 */
object RootRules {
    private val FWMARK = Regex("\\bfwmark\\s+0x([0-9A-Fa-f]+)(?:/0x[0-9A-Fa-f]+)?")
    private val LOOKUP = Regex("\\blookup\\s+(\\S+)")
    private const val NET_ID_MASK = 0xffffL

    /** Every netId that some fwmark in [lines] names. */
    fun netIdsInUse(lines: List<String>): Set<Int> = lines.mapNotNullTo(HashSet(), ::netIdOf)

    /** Whether some rule in [lines] marks [netId] and looks up the table of [ifName]. */
    fun routesThrough(lines: List<String>, netId: Int, ifName: String): Boolean = lines.any {
        netIdOf(it) == netId && tableOf(it) == ifName
    }

    /** The netIds of the rules in [lines] that look up the table of [ifName]. */
    fun netIdsRoutingThrough(lines: List<String>, ifName: String): Set<Int> =
        lines.filter { tableOf(it) == ifName }.mapNotNullTo(HashSet(), ::netIdOf)

    /**
     * The netIds in [RootCommands.NET_ID_MIN]..[RootCommands.NET_ID_MAX] of the rules in [lines]
     * that look up a table whose name starts with [prefix]. netd names a network's table after its
     * interface, so with WG Tunnel's interface prefix these are root VPN networks of ours.
     */
    fun netIdsRoutingThroughPrefix(lines: List<String>, prefix: String): Set<Int> =
        lines
            .filter { tableOf(it)?.startsWith(prefix) == true }
            .mapNotNullTo(HashSet(), ::netIdOf)
            .filterTo(HashSet()) { it in RootCommands.NET_ID_MIN..RootCommands.NET_ID_MAX }

    private fun netIdOf(line: String): Int? =
        FWMARK.find(line)?.groupValues?.get(1)?.toLongOrNull(16)?.let {
            (it and NET_ID_MASK).toInt()
        }

    private fun tableOf(line: String): String? = LOOKUP.find(line)?.groupValues?.get(1)
}
