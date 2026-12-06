package com.wgtunnel.backend.root

import android.content.Context
import co.touchlab.kermit.Logger
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import kotlinx.serialization.json.Json

/**
 * The session file and cleanup script of the root VPN network that is currently up. Both live in
 * the no-backup directory: they describe state of this boot only and must not be restored from a
 * backup.
 */
internal class RootSessionStore(context: Context) {
    private val log = Logger.withTag("RootVpnRuntime")
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    val sessionFile = File(context.noBackupFilesDir, SESSION_FILE_NAME)
    val cleanupScriptFile = File(context.noBackupFilesDir, CLEANUP_SCRIPT_NAME)

    /** The stored session, or null when there is none or it cannot be parsed. Never deletes. */
    fun read(): RootSession? {
        if (!sessionFile.isFile) {
            log.d { "No root VPN session file" }
            return null
        }
        return try {
            json.decodeFromString<RootSession>(sessionFile.readText())
        } catch (e: Exception) {
            log.w(e) { "Ignoring unreadable root VPN session file" }
            null
        }
    }

    @Throws(IOException::class)
    fun write(session: RootSession) {
        writeAtomically(sessionFile, json.encodeToString(session))
    }

    /** Removes the session file and the cleanup script, which only make sense together. */
    fun delete() {
        for (file in listOf(sessionFile, cleanupScriptFile)) {
            if (file.exists() && !file.delete()) log.w { "Could not delete ${file.name}" }
        }
    }

    /** Writes the script the root helper's watchdog runs if the app dies with [session] up. */
    @Throws(IOException::class)
    fun writeCleanupScript(session: RootSession) {
        val script =
            RootCommands.cleanupScript(
                session,
                sessionFile.absolutePath,
                cleanupScriptFile.absolutePath,
            )
        writeAtomically(cleanupScriptFile, script)
    }

    /**
     * The id of the current boot, which tells a session of this boot from one left over before a
     * reboot. If the kernel's file cannot be read this returns a fixed placeholder: such sessions
     * then always look current and the caller falls back to checking the network itself.
     */
    fun bootId(): String =
        try {
            File(BOOT_ID_PATH).readText().trim().ifEmpty { UNKNOWN_BOOT_ID }
        } catch (e: IOException) {
            log.w(e) { "Cannot read $BOOT_ID_PATH" }
            UNKNOWN_BOOT_ID
        }

    // Through a temp file and a rename, so a crash never leaves a half-written file where the
    // cleanup script or the next start would read it.
    private fun writeAtomically(target: File, content: String) {
        val temp = File(target.parentFile, target.name + ".tmp")
        try {
            FileOutputStream(temp).use { out ->
                out.write(content.toByteArray(Charsets.UTF_8))
                out.fd.sync()
            }
            if (!temp.renameTo(target)) throw IOException("Cannot replace ${target.name}")
        } finally {
            temp.delete()
        }
    }

    private companion object {
        const val SESSION_FILE_NAME = "root_vpn_session.json"
        const val CLEANUP_SCRIPT_NAME = "root_vpn_cleanup.sh"
        const val BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"
        const val UNKNOWN_BOOT_ID = "unknown"
    }
}
