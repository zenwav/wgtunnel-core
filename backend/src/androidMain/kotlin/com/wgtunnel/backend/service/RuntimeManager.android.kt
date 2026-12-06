package com.wgtunnel.backend.service

import android.content.Intent
import co.touchlab.kermit.Logger
import com.wgtunnel.backend.AndroidApplicationProvider
import com.wgtunnel.backend.ApplicationProvider
import com.wgtunnel.backend.BackendRuntime
import com.wgtunnel.backend.BypassSocket
import com.wgtunnel.backend.exception.BackendException
import com.wgtunnel.backend.model.KillSwitchConfig
import com.wgtunnel.backend.root.RootVpnRuntime
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

actual class RuntimeManager actual constructor(applicationProvider: ApplicationProvider) {

    private val log = Logger.withTag("AndroidServiceManager")

    private val context = (applicationProvider as AndroidApplicationProvider).context

    actual val uapiPath: String
        get() = context.dataDir.absolutePath

    actual val vpnUsesOsTunFd: Boolean
        get() = true

    private val _vpnService = MutableStateFlow<VpnService?>(null)
    internal val vpnServiceFlow: StateFlow<VpnService?> = _vpnService.asStateFlow()

    private val _tunnelService = MutableStateFlow<TunnelService?>(null)
    internal val tunnelServiceFlow: StateFlow<TunnelService?> = _tunnelService.asStateFlow()

    private val _companionService = MutableStateFlow<VpnCompanionService?>(null)
    internal val companionServiceFlow: StateFlow<VpnCompanionService?> =
        _companionService.asStateFlow()

    internal fun set(service: VpnService) {
        _vpnService.value = service
        // A system Always-on start can reach here in root mode; it must not take the protector.
        if (!rootVpnEnabled) BypassSocket.setSocketProtector(service)
    }

    internal fun set(service: TunnelService) {
        _tunnelService.value = service
    }

    internal fun set(service: VpnCompanionService) {
        _companionService.value = service
    }

    fun clearVpnService() {
        // VpnService.onDestroy and onRevoke null the protector themselves just before this call.
        // In root mode that would leave the engine's sockets unprotected, so put the root one back.
        BypassSocket.setSocketProtector(if (rootVpnEnabled) RootVpnRuntime.get(context) else null)
        _vpnService.value = null
    }

    fun clearTunnelService() {
        _tunnelService.value = null
    }

    fun clearCompanionService() {
        _companionService.value = null
    }

    actual suspend fun getOrCreateVpnRuntime(): VpnRuntime {
        // companion is required for foreground notification
        getCompanionService()
        if (rootVpnEnabled) {
            stopVpnServiceBeforeRoot()
            val root = RootVpnRuntime.get(context)
            BypassSocket.setSocketProtector(root)
            delay(JNI_PROP_DELAY_MILLIS.milliseconds)
            return root
        }
        val vpnService = getVpnService()
        // re-apply protector in case of restart
        BypassSocket.setSocketProtector(vpnService)
        delay(JNI_PROP_DELAY_MILLIS.milliseconds)
        return vpnService
    }

    // A VpnService still alive when the root session starts would tear down under it. Wait for its
    // onDestroy, which clears _vpnService. stopVpnService() cannot be used: it clears _vpnService
    // after its own short wait even if onDestroy has not run yet. This one keeps it set.
    private suspend fun stopVpnServiceBeforeRoot() {
        val service = _vpnService.value ?: return
        // lockdown cannot coexist with root mode, and it must not be dropped by a root start
        if (service.isKillSwitchActive) throw rootStartBlockedByVpnService()
        service.shutdown()
        val gone =
            withTimeoutOrNull(ROOT_VPN_SERVICE_STOP_TIMEOUT_MILLIS.milliseconds) {
                vpnServiceFlow.first { it == null }
                true
            } == true
        if (!gone) throw rootStartBlockedByVpnService()
    }

    private fun rootStartBlockedByVpnService() =
        BackendException.InternalError("VPN service did not stop before root mode start")

    actual suspend fun getOrCreateTunnelRuntime(): TunnelRuntime {
        return getTunnelServiceInternal()
    }

    suspend fun stopVpnService() {
        val service = _vpnService.value ?: return
        // don't shut down the vpn if we have kill switch active
        if (service.isKillSwitchActive) return
        try {
            service.shutdown()
            withTimeoutOrNull(SERVICE_SHUTDOWN_TIMEOUT_MILLIS.milliseconds) {
                vpnServiceFlow.first { it == null }
            }
        } finally {
            clearVpnService()
        }
    }

    actual suspend fun destroyTunnelRuntime() {
        val service = _tunnelService.value ?: return
        try {
            service.shutdown()
            withTimeoutOrNull(SERVICE_SHUTDOWN_TIMEOUT_MILLIS.milliseconds) {
                tunnelServiceFlow.first { it == null }
            }
        } finally {
            clearTunnelService()
        }
    }

    suspend fun stopCompanionService() {
        val service = _companionService.value ?: return
        try {
            service.shutdown()
            withTimeoutOrNull(SERVICE_SHUTDOWN_TIMEOUT_MILLIS.milliseconds) {
                companionServiceFlow.first { it == null }
            }
        } finally {
            clearCompanionService()
        }
    }

    actual suspend fun destroyVpnRuntime(tunnelIds: List<Int>) {
        val root = RootVpnRuntime.get(context)
        if (root.hasSession) {
            root.teardown()
            BypassSocket.setSocketProtector(null)
        }
        stopVpnService()
        stopCompanionService()
    }

    internal suspend fun getVpnService(): VpnService {
        if (android.net.VpnService.prepare(context) != null) {
            throw BackendException.Unauthorized("Permission unavailable to use VpnService")
        }
        if (_vpnService.value == null) {
            VpnService.start(context, VpnService::class.java)
        }
        return withTimeoutOrThrow(SERVICE_START_TIMEOUT_MILLIS) {
            vpnServiceFlow.filterNotNull().first()
        }
    }

    internal suspend fun getCompanionService(): VpnCompanionService {
        if (_companionService.value == null) {
            context.startForegroundService(Intent(context, VpnCompanionService::class.java))
        }
        return withTimeoutOrThrow(SERVICE_START_TIMEOUT_MILLIS) {
            companionServiceFlow.filterNotNull().first()
        }
    }

    private suspend fun getTunnelServiceInternal(): TunnelService {
        if (_tunnelService.value == null) {
            context.startForegroundService(Intent(context, TunnelService::class.java))
        }
        return withTimeoutOrThrow(SERVICE_START_TIMEOUT_MILLIS) {
            tunnelServiceFlow.filterNotNull().first()
        }
    }

    // Android lockdown takes its LAN networks from KillSwitchConfig
    actual suspend fun setAllowedLocalNetworks(networks: Set<String>) = Unit

    actual suspend fun setKillSwitch(config: KillSwitchConfig?) {
        if (rootVpnEnabled && config != null) {
            throw BackendException.InternalError("Lockdown is not supported in root mode")
        }
        if (config == null) {
            val service = _vpnService.value ?: return
            service.setKillSwitch(null)
            // Lockdown held the VPN session open past its tunnels, so release it unless a
            // VPN tunnel still uses it
            if (!service.hasVpnTunnel) destroyVpnRuntime(emptyList())
            return
        }
        getCompanionService()
        getVpnService().setKillSwitch(config)
    }

    actual suspend fun isKillSwitchEnabled(): Boolean {
        return _vpnService.value == null || getVpnService().currentKillSwitchConfig != null
    }

    private suspend inline fun <T> withTimeoutOrThrow(
        timeoutMs: Long,
        crossinline block: suspend () -> T,
    ): T {
        return try {
            withTimeout(timeoutMs.milliseconds) { block() }
        } catch (e: TimeoutCancellationException) {
            log.e(e) { "Timed out waiting for service" }
            throw BackendException.InternalError("Failed to acquire service")
        }
    }

    companion object {
        const val JNI_PROP_DELAY_MILLIS = 50L
        const val SERVICE_START_TIMEOUT_MILLIS = 3_000L
        const val SERVICE_SHUTDOWN_TIMEOUT_MILLIS = 1_500L
        const val ROOT_VPN_SERVICE_STOP_TIMEOUT_MILLIS = 5_000L
        const val SPECIAL_USE_SERVICE_TYPE_ID = 1 shl 30
        const val DEFAULT_MTU = 1280

        // Android-only
        var alwaysOnCallback: AlwaysOnCallback? = null

        /** Root mode: the VPN runtime is [RootVpnRuntime], and `VpnService` is never used. */
        @Volatile var rootVpnEnabled: Boolean = false

        /**
         * Removes the root network a dead process left behind. Returns without asking for root when
         * there is no session file, so VPN mode users never get a root prompt.
         */
        suspend fun cleanupRootVpn() {
            withContext(Dispatchers.IO) { RootVpnRuntime.get(appContext()).cleanupStale() }
        }

        /** Whether root is available, asking the root manager if needed. */
        suspend fun requestRootAccess(): Boolean =
            withContext(Dispatchers.IO) { RootVpnRuntime.get(appContext()).requestRoot() }

        private fun appContext() =
            (BackendRuntime.requireProvider() as AndroidApplicationProvider).context
    }
}
