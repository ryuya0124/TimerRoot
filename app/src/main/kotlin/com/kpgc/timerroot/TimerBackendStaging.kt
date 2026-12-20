package com.kpgc.timerroot

import android.content.Context
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest

/** Stage the BZK6 bootstrap in TimerRoot's own device-protected storage. */
object TimerBackendStaging {
    private const val PREFS = "timerroot"
    private const val DISABLE_MODULES = "disable_modules"
    private const val NEXT7_HASH =
        "ba2b3e8ba56911ee1a93c695fd95695d70502ec5b8af325c146de4d10909f74e"
    private const val NEXT5_HASH =
        "a0e33f2a6f0710781f40925f3d2fdb16f5e515523242a96c41cd8aca95224425"
    private const val KSU_HASH =
        "ab76887f0e45cf68ed886897950493fad6a131693820eec55f6c58ebc355fe95"

    @JvmStatic
    fun disableModulesOnLaunch(context: Context): Boolean =
        context.createDeviceProtectedStorageContext()
            .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(DISABLE_MODULES, false)

    @JvmStatic
    fun setDisableModulesOnLaunch(context: Context, enabled: Boolean): Boolean =
        context.createDeviceProtectedStorageContext()
            .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(DISABLE_MODULES, enabled).commit()

    @JvmStatic
    fun prepare(context: Context, variant: String, managerPackage: String): String? = try {
        val (asset, hash) = when (variant) {
            GalaxyBackendPolicy.NEXT5 -> "bzk6/kernelsu-next-uapi5.ksud" to NEXT5_HASH
            GalaxyBackendPolicy.NEXT -> "bzk6/kernelsu-next.ksud" to NEXT7_HASH
            GalaxyBackendPolicy.OFFICIAL -> "samsung/libksud-kernelsu.so" to KSU_HASH
            else -> throw IllegalArgumentException("Unsupported backend: $variant")
        }
        val de = context.createDeviceProtectedStorageContext()
        val base = de.filesDir.parentFile ?: error("Device-protected storage unavailable")
        stage(context, "bzk6/timer-bootstrap", File(base, "bootstrap"), null)
        stage(context, asset, File(base, "ksud"), hash)
        File(base, "pinned_backend").apply {
            if (!exists() && !createNewFile()) error("Backend marker unavailable")
        }
        if (!de.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString("su_manager", managerPackage)
                .putBoolean("soft_reboot", false)
                .commit()) error("Manager selection could not be saved")
        null
    } catch (error: Exception) {
        "TimerRoot backend preparation failed: $error"
    }

    private fun stage(context: Context, asset: String, destination: File, expectedHash: String?) {
        val tmp = File(destination.parentFile, "${destination.name}.new")
        try {
            context.assets.open(asset).use { input ->
                FileOutputStream(tmp).use { output -> input.copyTo(output) }
            }
            if (expectedHash != null) {
                val digest = MessageDigest.getInstance("SHA-256")
                tmp.inputStream().use { input ->
                    val chunk = ByteArray(64 * 1024)
                    while (true) {
                        val count = input.read(chunk)
                        if (count < 0) break
                        digest.update(chunk, 0, count)
                    }
                }
                val actual = digest.digest().joinToString("") { "%02x".format(it) }
                check(actual == expectedHash) { "$asset hash mismatch" }
            }
            check(tmp.setExecutable(true, false)) { "Cannot make $asset executable" }
            check(tmp.renameTo(destination)) { "Cannot stage $asset" }
        } finally {
            tmp.delete()
        }
    }
}
