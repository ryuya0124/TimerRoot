package com.kpgc.timerroot

import android.content.Context
import android.content.pm.PackageManager

/** The manager and embedded driver must be a reviewed pair on BZK6. */
object GalaxyBackendPolicy {
    const val NEXT = "com.rifsxd.ksunext"
    const val OFFICIAL = "me.weishu.kernelsu"

    data class Status(
        val packageName: String,
        val label: String,
        val installedVersion: String,
        val installedCode: Long,
        val compatible: Boolean,
    )

    @JvmStatic
    fun inspect(context: Context, packageName: String): Status {
        require(packageName == NEXT || packageName == OFFICIAL)
        val label = if (packageName == NEXT) "KernelSU-Next" else "KernelSU"
        return try {
            val info = context.packageManager.getPackageInfo(packageName, 0)
            val code = info.longVersionCode
            val version = info.versionName ?: "unknown"
            val compatible = if (packageName == NEXT) {
                (code == 33763L || code == 33764L) &&
                    version.removePrefix("v").startsWith("3.4.2")
            } else {
                (code == 32767L || code == 32772L) &&
                    version.removePrefix("v").startsWith("3.3.2")
            }
            Status(packageName, label, version, code, compatible)
        } catch (_: PackageManager.NameNotFoundException) {
            Status(packageName, label, "not installed", 0L, false)
        }
    }

    @JvmStatic
    fun problem(context: Context, packageName: String): String? {
        val status = inspect(context, packageName)
        if (status.compatible) return null
        return if (status.installedCode == 0L) {
            "Install the selected ${status.label} manager first ($packageName)"
        } else {
            "${status.label} ${status.installedVersion} (${status.installedCode}) is not a reviewed manager version for this Galaxy backend"
        }
    }
}
