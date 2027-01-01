package com.kpgc.timerroot

import android.content.Context
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest

/** Stage the BZK6 bootstrap in TimerRoot's own device-protected storage. */
object TimerBackendStaging {
    private const val PREFS = "timerroot"
    private const val DISABLE_MODULES = "disable_modules"
    private const val NEXT350_HASH =
        "fda7aeee8b3247140191538c35105dea1a151ed232ffd11ede8f03899eae5a78"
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
        val manager = GalaxyBackendPolicy.inspect(context, variant)
        require(manager.compatible && manager.packageName == managerPackage) {
            "Selected manager is not compatible with this Galaxy backend"
        }
        val (asset, hash) = when (variant) {
            GalaxyBackendPolicy.NEXT, GalaxyBackendPolicy.NEXT_SPOOFED ->
                "samsung/libksud-next-350.so" to NEXT350_HASH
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
