package com.wgtunnel.backend.root

import android.content.Context
import android.net.LocalServerSocket
import android.net.LocalSocket
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import co.touchlab.kermit.Logger
import com.wgtunnel.backend.exception.BackendException
import java.io.FileDescriptor
import java.io.IOException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

private val log = Logger.withTag("RootVpnRuntime")

private const val EXCHANGE_TIMEOUT_MS = 5_000L
private const val CLEANUP_WAIT_MS = 1_000L
private const val SOCKET_PREFIX = "wgtunnel.root."
private const val WATCHDOG_SUFFIX = "W"
private const val WATCHDOG_DONE = "done"
private const val ROOT_UID = 0

/**
 * A TUN device made by the root helper, and the watchdog connection that goes with it.
 *
 * The watchdog is the root helper's second connection. While it stays open the helper does nothing.
 * If it ends without [release] having said `done`, the helper runs the cleanup script, because that
 * means this process died. [pfd] is the caller's to close; the device is gone once it and every
 * copy of it are closed.
 */
internal class RootTun(val pfd: ParcelFileDescriptor, private val watchdog: LocalSocket) {
    private val released = AtomicBoolean(false)

    /**
     * Ends the watchdog. With [deliberate] the helper is told `done` first and cleans up nothing;
     * without it the helper sees the connection drop and runs the cleanup script.
     */
    fun release(deliberate: Boolean) {
        if (released.compareAndSet(false, true)) closeWatchdog(watchdog, deliberate)
    }
}

private fun closeWatchdog(watchdog: LocalSocket, deliberate: Boolean) {
    if (deliberate) {
        try {
            watchdog.outputStream.run {
                write(WATCHDOG_DONE.toByteArray(Charsets.US_ASCII))
                flush()
            }
        } catch (e: IOException) {
            log.w(e) { "Could not tell the root watchdog we are done" }
        }
    }
    try {
        watchdog.close()
    } catch (e: IOException) {
        log.w(e) { "Could not close the root watchdog connection" }
    }
}

/**
 * Has the root helper create a TUN device and receives it over an abstract unix socket.
 *
 * The helper connects twice (see `roothelper.c`). Connection 1 carries the token and the TUN fd and
 * nothing else. Connection 2 carries the token and `W` and is the watchdog. Only peers running as
 * uid 0 that send exactly that are accepted, anything else is closed and ignored.
 */
internal class RootTunFactory(private val context: Context, private val shell: RootShell) {
    private val random = SecureRandom()

    /**
     * Creates the TUN device [ifName]. If this process dies, the helper's watchdog runs the script
     * at [cleanupScriptPath], or cleans up on its own when that script is gone (see
     * [RootCommands.watchdogCommand]).
     *
     * @throws BackendException.InternalError when root is missing, the helper fails, or it does not
     *   deliver the device within 5 seconds.
     */
    suspend fun create(ifName: String, cleanupScriptPath: String): RootTun {
        val socketName = "$SOCKET_PREFIX${UUID.randomUUID()}"
        val token = newToken()

        // Done before the clock starts: the first su call can wait on a root prompt.
        val command =
            withContext(Dispatchers.IO) {
                if (!shell.isRoot()) {
                    throw BackendException.InternalError("Root access is not available")
                }
                try {
                    RootCommands.helperTun(
                        RootHelperBinary.path(context),
                        ifName,
                        socketName,
                        token,
                        cleanupScriptPath,
                    )
                } catch (e: IOException) {
                    throw BackendException.InternalError(
                        "Could not prepare the root helper: ${e.message}",
                    )
                }
            }

        val server =
            try {
                LocalServerSocket(socketName)
            } catch (e: IOException) {
                throw BackendException.InternalError(
                    "Could not listen for the root helper: ${e.message}",
                )
            }
        val exchange = Exchange(server, token.toByteArray(Charsets.US_ASCII))
        // Accepting must be under way before the helper runs, and keeps going while it blocks us.
        CoroutineScope(Dispatchers.IO).launch { exchange.run() }
        val timer =
            CoroutineScope(Dispatchers.Default).launch {
                delay(EXCHANGE_TIMEOUT_MS)
                exchange.abort(
                    BackendException.InternalError(
                        "The root helper did not hand over the TUN device within " +
                            "${EXCHANGE_TIMEOUT_MS / 1000} s",
                    ),
                )
            }

        var tun: RootTun? = null
        try {
            val helper = withContext(Dispatchers.IO) { shell.run(command) }
            if (!helper.isSuccess) {
                throw BackendException.InternalError(
                    helper.err.joinToString("; ").ifBlank {
                        "The root helper exited with code ${helper.code}"
                    },
                )
            }
            tun = exchange.result.await()
            return tun
        } finally {
            timer.cancel()
            if (tun == null) abandon(exchange)
        }
    }

    // The start failed or was cancelled. Whatever the exchange got, or is still getting, is not
    // going to be used: it is closed before this returns (the wait is bounded, in case the thread
    // blocked in accept() does not wake).
    private suspend fun abandon(exchange: Exchange) {
        exchange.abort(BackendException.InternalError("The root TUN handoff was abandoned"))
        withContext(NonCancellable) {
            // Only a finished exchange has a result to hand back, and then nobody else will use it.
            runCatching { exchange.result.await() }
                .getOrNull()
                ?.let { orphan ->
                    runCatching { orphan.pfd.close() }
                    orphan.release(deliberate = true)
                }
            withTimeoutOrNull(CLEANUP_WAIT_MS) { exchange.finished.await() }
        }
    }

    private fun newToken(): String {
        val bytes = ByteArray(16).also(random::nextBytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    /**
     * One run of the fd handoff. [run] blocks and is meant for a background thread; it never throws
     * and settles [result] exactly once: with the [RootTun], or with the failure. [abort] settles
     * it with a failure from any thread and wakes up whatever [run] is blocked on.
     */
    private class Exchange(private val server: LocalServerSocket, token: ByteArray) {
        private enum class State {
            RUNNING,
            DONE,
            ABORTED,
        }

        private sealed interface Admitted {
            class Tun(val pfd: ParcelFileDescriptor) : Admitted

            object Watchdog : Admitted
        }

        private val tunHello = token
        private val watchdogHello = token + WATCHDOG_SUFFIX.toByteArray(Charsets.US_ASCII)
        private val lock = Any()
        private var state = State.RUNNING
        private val pending = mutableListOf<LocalSocket>()

        val result = CompletableDeferred<RootTun>()

        /** Completes when [run] has closed everything it held. */
        val finished = CompletableDeferred<Unit>()

        fun run() {
            var pfd: ParcelFileDescriptor? = null
            var watchdog: LocalSocket? = null
            try {
                while (pfd == null || watchdog == null) {
                    val peer = accept()
                    when (val admitted = admit(peer, pfd != null, watchdog != null)) {
                        is Admitted.Tun -> pfd = admitted.pfd
                        Admitted.Watchdog -> watchdog = peer
                        null -> {}
                    }
                }
                val tun = RootTun(pfd, watchdog)
                synchronized(lock) {
                    check(state == State.RUNNING) { "The root TUN handoff was aborted" }
                    state = State.DONE
                    result.complete(tun)
                }
            } catch (t: Throwable) {
                // The helper's side of what we hold must not outlive a failed start. Telling the
                // watchdog `done` keeps it from running the cleanup script for a start that never
                // became a session.
                pfd?.let { runCatching { it.close() } }
                watchdog?.let { closeWatchdog(it, deliberate = true) }
                abort(
                    t as? BackendException
                        ?: BackendException.InternalError(
                            "The root TUN handoff failed: ${t.message ?: t.javaClass.simpleName}",
                        ),
                )
            } finally {
                closeServer()
                finished.complete(Unit)
            }
        }

        /** Fails the exchange with [cause], unless it had already finished or failed. */
        fun abort(cause: BackendException) {
            val sockets =
                synchronized(lock) {
                    if (state != State.RUNNING) return
                    state = State.ABORTED
                    result.completeExceptionally(cause)
                    pending.toList()
                }
            // Closing a socket does not wake a thread blocked on it, shutting it down does. The
            // thread closes what it holds itself once it is awake.
            sockets.forEach { runCatching { it.shutdownInput() } }
            closeServer()
        }

        private fun accept(): LocalSocket {
            val peer =
                try {
                    server.accept()
                } catch (e: IOException) {
                    throw BackendException.InternalError(
                        "The root helper connection failed: ${e.message}",
                    )
                }
            synchronized(lock) {
                if (state == State.RUNNING) {
                    pending += peer
                    return peer
                }
            }
            closeQuietly(peer)
            throw BackendException.InternalError("The root TUN handoff was aborted")
        }

        // Returns what the connection is, or null after closing it. A connection that becomes the
        // watchdog stays open and is the caller's.
        private fun admit(peer: LocalSocket, haveTun: Boolean, haveWatchdog: Boolean): Admitted? {
            val received = mutableListOf<FileDescriptor>()
            var keep = false
            try {
                val uid = peer.peerCredentials.uid
                if (uid != ROOT_UID) {
                    log.w { "Ignored a connection from uid $uid" }
                    return null
                }
                // Lets a peer that never sends anything cost us the exchange's 5 s and no more.
                peer.soTimeout = EXCHANGE_TIMEOUT_MS.toInt()
                val buffer = ByteArray(watchdogHello.size)
                var length = 0
                val input = peer.inputStream
                while (length < buffer.size) {
                    val n = input.read(buffer, length, buffer.size - length)
                    if (n < 0) break
                    length += n
                    // The fds arrive with the read that returns their data, not before.
                    peer.ancillaryFileDescriptors?.let { received += it }
                }
                val hello = buffer.copyOf(length)
                return when {
                    MessageDigest.isEqual(hello, tunHello) -> {
                        if (haveTun || received.size != 1) {
                            log.w { "Ignored a TUN connection with ${received.size} fds" }
                            null
                        } else {
                            Admitted.Tun(ParcelFileDescriptor.dup(received[0]))
                        }
                    }
                    MessageDigest.isEqual(hello, watchdogHello) -> {
                        if (haveWatchdog || received.isNotEmpty()) {
                            log.w { "Ignored an unexpected watchdog connection" }
                            null
                        } else {
                            keep = true
                            synchronized(lock) { pending.remove(peer) }
                            Admitted.Watchdog
                        }
                    }
                    else -> {
                        log.w { "Ignored a connection with the wrong token" }
                        null
                    }
                }
            } catch (e: IOException) {
                log.w(e) { "Ignored a connection that failed" }
                return null
            } finally {
                received.forEach(::closeFd)
                if (!keep) {
                    synchronized(lock) { pending.remove(peer) }
                    closeQuietly(peer)
                }
            }
        }

        // shutdown() first: close() alone leaves a thread blocked in accept() blocked.
        private fun closeServer() {
            runCatching { server.fileDescriptor?.let { Os.shutdown(it, OsConstants.SHUT_RDWR) } }
            runCatching { server.close() }
        }

        private fun closeQuietly(socket: LocalSocket) {
            runCatching { socket.close() }
        }

        private fun closeFd(fd: FileDescriptor) {
            runCatching { Os.close(fd) }
        }
    }
}
