package com.wgtunnel.backend.root

import co.touchlab.kermit.Logger
import com.topjohnwu.superuser.NoShellException
import com.topjohnwu.superuser.Shell

internal data class RootShellResult(
    val command: String,
    val code: Int,
    val out: List<String>,
    val err: List<String>,
) {
    /**
     * Exit code 0, and for `ndc`, which always exits 0, a `200` reply (or, for a destroy, a network
     * that is already gone).
     */
    val isSuccess: Boolean
        get() =
            code == 0 &&
                (!command.startsWith(NDC_PREFIX) ||
                    RootCommands.isNdcOk(out) ||
                    RootCommands.isAlreadyDestroyed(command, out))

    /** What the command printed, for a failure message: `ndc` replies on stdout only. */
    val output: String
        get() = (err + out).filter { it.isNotBlank() }.joinToString("; ")

    private companion object {
        const val NDC_PREFIX = "ndc "
    }
}

/**
 * A root shell of its own for root mode. It is not libsu's shared main shell (`Shell.cmd`, which
 * [com.wgtunnel.backend.shell.ShellExecutor] uses): that one is also used for user scripts, and
 * libsu keeps it as a non-root shell for the whole process if root was missing when it was first
 * created.
 *
 * The shell is created on first use and rebuilt when it died or lost root. All calls are
 * serialised, so a batch from [runAll] is never interleaved with another caller's commands.
 */
internal class RootShell {
    private val log = Logger.withTag("RootVpnRuntime")
    private var shell: Shell? = null

    /** Whether a root shell is available, asking for root (and rebuilding the shell) if needed. */
    @Synchronized fun isRoot(): Boolean = rootShell() != null

    /**
     * Runs [command] and waits for it to finish. Without root the result is a failure with code
     * [Shell.Result.JOB_NOT_EXECUTED].
     */
    @Synchronized
    fun run(command: String): RootShellResult {
        val current =
            rootShell()
                ?: return RootShellResult(
                    command,
                    Shell.Result.JOB_NOT_EXECUTED,
                    emptyList(),
                    listOf(NO_ROOT),
                )
        log.d { "su: $command" }
        val result =
            try {
                val result = current.newJob().add(command).to(ArrayList(), ArrayList()).exec()
                RootShellResult(command, result.code, result.out.toList(), result.err.toList())
            } catch (e: Exception) {
                log.e(e) { "Root shell failed: $command" }
                discard()
                RootShellResult(
                    command,
                    Shell.Result.JOB_NOT_EXECUTED,
                    emptyList(),
                    listOf(e.message ?: e.javaClass.simpleName),
                )
            }
        if (!result.isSuccess) {
            log.w { "Root command failed (exit ${result.code}): $command: ${result.output}" }
        }
        return result
    }

    /** Runs [commands] in order and returns the first failure, or null when all succeeded. */
    @Synchronized
    fun runAll(commands: List<String>): RootShellResult? {
        for (command in commands) {
            val result = run(command)
            if (!result.isSuccess) return result
        }
        return null
    }

    private fun rootShell(): Shell? {
        shell?.let { if (it.isAlive && it.isRoot) return it }
        discard()
        val built =
            try {
                Shell.Builder.create().build("su")
            } catch (e: NoShellException) {
                log.w(e) { "No root shell: $NO_ROOT" }
                return null
            } catch (e: RuntimeException) {
                log.e(e) { "Could not start a root shell" }
                return null
            }
        if (!built.isRoot) {
            log.w { "su started a shell without root" }
            runCatching { built.close() }
            return null
        }
        shell = built
        return built
    }

    private fun discard() {
        val old = shell ?: return
        shell = null
        runCatching { old.close() }
    }

    private companion object {
        const val NO_ROOT = "Root access is not available"
    }
}
