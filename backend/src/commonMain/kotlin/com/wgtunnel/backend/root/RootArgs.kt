package com.wgtunnel.backend.root

import com.wgtunnel.backend.model.network.InetNetwork
import com.wgtunnel.backend.util.NetworkUtils

/**
 * Validation and quoting for every value that ends up in a root shell command line.
 *
 * Commands run through `su`, so nothing is interpolated unless it was validated and then wrapped
 * with [quote].
 */
object RootArgs {
    private val INTERFACE_NAME = Regex("^[A-Za-z0-9._-]{1,15}$")
    private val SEARCH_DOMAIN = Regex("^[A-Za-z0-9-]{1,63}(\\.[A-Za-z0-9-]{1,63})*\\.?$")
    private val IP_LITERAL = Regex("^[0-9A-Fa-f:.]+$")
    private val SESSION_ID = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

    /** Wraps [arg] in single quotes, turning each embedded `'` into `'\''`. */
    fun quote(arg: String): String = "'" + arg.replace("'", "'\\''") + "'"

    fun isValidInterfaceName(name: String): Boolean = INTERFACE_NAME.matches(name)

    fun isValidSearchDomain(domain: String): Boolean = SEARCH_DOMAIN.matches(domain)

    /** Whether [id] is a root session id: a lowercase UUID, as `UUID.toString()` writes it. */
    fun isValidSessionId(id: String): Boolean = SESSION_ID.matches(id)

    /**
     * Parses an IP address or CIDR network without any DNS lookup. Returns null when [raw] is not
     * one, or when the canonical host would contain anything but address characters (an IPv6 zone
     * id, for example).
     */
    fun canonicalNetwork(raw: String): InetNetwork? {
        // The address parser reads an empty string as the loopback address.
        if (raw.isBlank()) return null
        val network =
            try {
                NetworkUtils.parseInetNetwork(raw)
            } catch (_: RuntimeException) {
                return null
            }
        return network.takeIf { IP_LITERAL.matches(it.hostAddress) }
    }
}
