package com.wgtunnel.backend.dns

import android.net.Network
import co.touchlab.kermit.Logger
import java.net.Inet4Address
import java.net.Inet6Address
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

@OptIn(ExperimentalAtomicApi::class)
internal object UnderlayDnsBridge {
    private val log = Logger.withTag("UnderlayDnsBridge")
    private val underlayNetworkHandle = AtomicLong(0L)
    private val vpnHandleLock = Any()
    private var vpnServiceNetworkHandle = 0L
    private var rootNetworkHandle = 0L
    private var vpnNetworkHandle = 0L // what the native side currently has

    @OptIn(ExperimentalAtomicApi::class)
    private val underlayNetwork = AtomicReference<Network?>(null)

    @JvmStatic private external fun setUnderlayNetworkHandleNative(handle: Long)

    @JvmStatic private external fun setVpnNetworkHandleNative(handle: Long)

    fun setUnderlayNetwork(network: Network?) {
        underlayNetwork.store(network)
        val handle = network?.networkHandle ?: 0L
        val previous = underlayNetworkHandle.exchange(handle)
        if (previous != handle) {
            setUnderlayNetworkHandleNative(handle)
            log.d { "Underlay network handle $previous to $handle" }
        }
    }

    fun setVpnNetwork(network: Network?) {
        synchronized(vpnHandleLock) {
            vpnServiceNetworkHandle = network?.networkHandle ?: 0L
            pushVpnHandleLocked()
        }
    }

    /**
     * The network of a root-made tunnel. It outranks [setVpnNetwork] while it is set, so a late
     * `VpnService` callback clearing its own handle cannot cut the root tunnel's FakeDNS upstream.
     */
    fun setRootVpnNetwork(network: Network?) {
        synchronized(vpnHandleLock) {
            rootNetworkHandle = network?.networkHandle ?: 0L
            pushVpnHandleLocked()
        }
    }

    // The native side gets the root handle when there is one, else the VpnService's.
    private fun pushVpnHandleLocked() {
        val handle = if (rootNetworkHandle != 0L) rootNetworkHandle else vpnServiceNetworkHandle
        val previous = vpnNetworkHandle
        if (previous != handle) {
            vpnNetworkHandle = handle
            setVpnNetworkHandleNative(handle)
            log.d { "VPN network handle $previous to $handle" }
        }
    }

    @JvmStatic
    fun lookupOnUnderlayNetwork(host: String, networkFamily: String): String {
        val network =
            underlayNetwork.load()
                ?: run {
                    log.w { "lookupOnUnderlayNetwork: no underlay network" }
                    log.d { "lookupOnUnderlayNetwork: no underlay for $host" }
                    return ""
                }
        return try {
            val addrs = network.getAllByName(host)
            val filtered =
                when (networkFamily) {
                    "ip4" -> addrs.filterIsInstance<Inet4Address>()
                    "ip6" -> addrs.filterIsInstance<Inet6Address>()
                    else -> addrs.toList()
                }
            filtered.mapNotNull { it.hostAddress }.joinToString("\n")
        } catch (e: Exception) {
            log.e(e) { "lookupOnUnderlayNetwork failed" }
            log.d { "lookupOnUnderlayNetwork failed for $host" }
            ""
        }
    }
}
