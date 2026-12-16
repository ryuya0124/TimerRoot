package com.kpgc.timerroot

import android.content.Context
import android.os.SystemClock
import java.io.File

/** One manual native attempt per kernel boot, including process death. */
object GalaxyRunState {
    enum class Phase { READY, RUNNING, FAILED, SUCCEEDED }
    data class Status(val phase: Phase, val reason: String = "")

    private const val PREFS = "galaxy_run_state"
    private const val BOOT = "boot_uuid"
    private const val PHASE = "phase"
    private const val REASON = "reason"
    private val bootFile = File("/proc/sys/kernel/random/boot_id")
    private val nativeLog = File("/data/local/tmp/timer_last.log")
    private val bzk6Log = File("/data/local/tmp/timer-bzk6-app.log")

    private fun prefs(context: Context) = context.createDeviceProtectedStorageContext()
        .getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun bootId(): String = bootFile.readText().trim().also {
        check(it.matches(Regex("[0-9a-fA-F-]{36}"))) { "Kernel boot ID unavailable" }
    }

    private fun legacyAttempt(): Status? {
        val bootTime = System.currentTimeMillis() - SystemClock.elapsedRealtime()
        if (bzk6Log.isFile && bzk6Log.lastModified() >= bootTime - 5_000L) {
            return Status(Phase.FAILED, "bzk6_attempt_this_boot")
        }
        if (!nativeLog.isFile) return null
        if (nativeLog.lastModified() < bootTime - 5_000L) return null
        val text = nativeLog.readText().take(100_000)
        if (!text.contains("mode shell=1") && !text.contains("mode shell=0 fake=1")) return null
        val reason = if (text.contains("no call_site has low21")) "timer_site_wrong" else ""
        return Status(Phase.FAILED, reason)
    }

    @JvmStatic
    @Synchronized
    fun status(context: Context): Status {
        val boot = bootId()
        val stored = prefs(context)
        if (stored.getString(BOOT, null) == boot) {
            val phase = runCatching {
                Phase.valueOf(stored.getString(PHASE, Phase.READY.name)!!)
            }.getOrDefault(Phase.READY)
            if (phase == Phase.READY && bzk6Log.isFile) {
                val bootTime = System.currentTimeMillis() - SystemClock.elapsedRealtime()
                if (bzk6Log.lastModified() >= bootTime - 5_000L) {
                    stored.edit().putString(PHASE, Phase.FAILED.name)
                        .putString(REASON, "bzk6_attempt_this_boot").commit()
                    return Status(Phase.FAILED, "bzk6_attempt_this_boot")
                }
            }
            return Status(phase, stored.getString(REASON, "") ?: "")
        }
        val legacy = legacyAttempt() ?: return Status(Phase.READY)
        check(stored.edit().putString(BOOT, boot).putString(PHASE, legacy.phase.name)
            .putString(REASON, legacy.reason).commit()) { "Could not persist attempt state" }
        return legacy
    }

    @JvmStatic
    fun safeStatus(context: Context): Status =
        runCatching { status(context) }.getOrElse { Status(Phase.FAILED, "boot_id_unavailable") }

    /** Correct an earlier UI false negative when the completed native log
     * and the live driver agree on the same kernel boot. */
    @JvmStatic
    @Synchronized
    fun reconcileBzk6Success(context: Context, driverActive: Boolean) {
        if (!driverActive || safeStatus(context).phase != Phase.FAILED || !bzk6Log.isFile)
            return
        val bootTime = System.currentTimeMillis() - SystemClock.elapsedRealtime()
        if (bzk6Log.lastModified() < bootTime - 5_000L) return
        val tail = runCatching { bzk6Log.readText().takeLast(20_000) }
            .getOrDefault("")
        if (tail.contains("KERNELSU_CONTROL_VALIDATED") ||
            tail.contains("KERNELSU_PROOF_VALIDATED"))
            finish(context, true, "")
    }

    @JvmStatic
    @Synchronized
    fun claim(context: Context): Boolean {
        if (status(context).phase != Phase.READY) return false
        return prefs(context).edit().putString(BOOT, bootId())
            .putString(PHASE, Phase.RUNNING.name).remove(REASON).commit()
    }

    @JvmStatic
    @Synchronized
    fun finish(context: Context, success: Boolean, reason: String) {
        val boot = bootId()
        val stored = prefs(context)
        if (stored.getString(BOOT, null) != boot) return
        stored.edit().putString(PHASE, if (success) Phase.SUCCEEDED.name else Phase.FAILED.name)
            .putString(REASON, reason).commit()
    }
}
