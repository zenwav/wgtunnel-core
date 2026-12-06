package com.wgtunnel.backend.root

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import co.touchlab.kermit.Logger
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.zip.ZipFile

/**
 * Locates `libwgt-roothelper.so`, the native root helper, as a file root can execute.
 *
 * It is a normal native library, so it sits in [ApplicationInfo.nativeLibraryDir] when the
 * installer extracted native libraries. WG Tunnel does not extract them by default, so otherwise
 * the helper is copied out of the installed APK (or split APKs) into the code cache.
 */
internal object RootHelperBinary {
    private const val LIBRARY_NAME = "libwgt-roothelper.so"
    private const val BINARY_NAME = "wgt-roothelper"
    private const val STAMP_NAME = "wgt-roothelper.stamp"

    private val log = Logger.withTag("RootVpnRuntime")

    /** Returns the absolute path of the helper, extracting it first if needed. */
    @Synchronized
    @Throws(IOException::class)
    fun path(context: Context): String {
        val info = context.applicationInfo
        val packaged = info.nativeLibraryDir?.let { File(it, LIBRARY_NAME) }
        if (packaged != null && packaged.exists()) return packaged.absolutePath

        val binary = File(context.codeCacheDir, BINARY_NAME)
        val stampFile = File(context.codeCacheDir, STAMP_NAME)
        val stamp = lastUpdateTime(context).toString()
        if (binary.canExecute() && readStamp(stampFile) == stamp) return binary.absolutePath

        extract(info, binary)
        stampFile.writeText(stamp)
        log.d { "Extracted $LIBRARY_NAME to ${binary.absolutePath}" }
        return binary.absolutePath
    }

    private fun readStamp(file: File): String? =
        try {
            file.takeIf { it.isFile }?.readText()
        } catch (_: IOException) {
            null
        }

    // The install time changes with every update, so a changed helper is never left behind.
    @Suppress("DEPRECATION")
    private fun lastUpdateTime(context: Context): Long =
        try {
            context.packageManager.getPackageInfo(context.packageName, 0).lastUpdateTime
        } catch (e: PackageManager.NameNotFoundException) {
            throw IOException("Cannot read the package install time", e)
        }

    private fun extract(info: ApplicationInfo, target: File) {
        val apks = buildList {
            info.sourceDir?.let(::add)
            info.splitSourceDirs?.let(::addAll)
        }
        val zips = ArrayList<ZipFile>()
        try {
            for (apk in apks) {
                try {
                    zips += ZipFile(apk)
                } catch (e: IOException) {
                    log.w(e) { "Cannot open $apk" }
                }
            }
            // The device's preferred ABI wins, wherever in the split APKs its copy is.
            for (abi in Build.SUPPORTED_ABIS) {
                val entryName = "lib/$abi/$LIBRARY_NAME"
                for (zip in zips) {
                    val entry = zip.getEntry(entryName) ?: continue
                    zip.getInputStream(entry).use { install(it, target) }
                    return
                }
            }
        } finally {
            zips.forEach { runCatching { it.close() } }
        }
        throw IOException(
            "$LIBRARY_NAME is not packaged for ${Build.SUPPORTED_ABIS.joinToString()}",
        )
    }

    // Through a temp file and a rename, so a running helper keeps its old inode and a crash never
    // leaves a half-written binary behind.
    private fun install(input: InputStream, target: File) {
        val temp = File(target.parentFile, target.name + ".tmp")
        try {
            temp.outputStream().use { input.copyTo(it) }
            if (!temp.setExecutable(true, false)) {
                throw IOException("Cannot make ${temp.name} executable")
            }
            if (!temp.renameTo(target)) {
                throw IOException("Cannot move ${temp.name} to ${target.name}")
            }
        } finally {
            temp.delete()
        }
    }
}
