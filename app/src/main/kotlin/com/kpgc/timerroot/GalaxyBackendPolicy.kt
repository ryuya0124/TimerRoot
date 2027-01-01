package com.kpgc.timerroot

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import java.security.MessageDigest

/** The manager and embedded driver must be a reviewed pair on BZK6. */
object GalaxyBackendPolicy {
    const val NEXT = "com.rifsxd.ksunext"
    const val NEXT_SPOOFED = "com.rifsxd.ksunext#spoofed"
    const val OFFICIAL = "me.weishu.kernelsu"
    private const val NEXT_SIGNER_SHA256 =
        "79e590113c4c4c0c222978e413a5faa801666957b1212a328e46c00c69821bf7"

    data class Status(
        val packageName: String,
        val label: String,
        val installedVersion: String,
        val installedCode: Long,
        val compatible: Boolean,
    )

    @JvmStatic
    fun inspect(context: Context, packageName: String): Status {
        require(packageName == NEXT || packageName == NEXT_SPOOFED ||
            packageName == OFFICIAL)
        val label = when (packageName) {
            NEXT_SPOOFED -> "KernelSU-Next · 3.5.0+ (spoofed)"
            NEXT -> "KernelSU-Next · 3.5.0+"
            else -> "KernelSU"
        }
        val pm = context.packageManager
        val installedPackage = if (packageName == NEXT_SPOOFED)
            NEXT else packageName
        val standard = try {
            pm.getPackageInfo(installedPackage, 0)
        } catch (_: PackageManager.NameNotFoundException) {
            null
        }
        val standardStatus = standard?.let { info ->
            val code = info.longVersionCode
            val version = info.versionName ?: "unknown"
            val compatible = when (packageName) {
                NEXT, NEXT_SPOOFED -> code >= 33808L && nextVersionAtLeast350(version)
                else -> (code == 32767L || code == 32772L) &&
                    version.removePrefix("v").startsWith("3.3.2")
            }
            Status(installedPackage, label, version, code, compatible)
        }
        if (packageName != NEXT_SPOOFED &&
            (standardStatus?.compatible == true || packageName == OFFICIAL)) {
            return standardStatus ?: Status(installedPackage, label, "not installed", 0L, false)
        }
        // UAPI 7 has a separate UI choice for the randomized package. Never
        // turn an explicit standard-manager selection into the spoofed app.
        if (packageName == NEXT) {
            return standardStatus ?: Status(installedPackage, label, "not installed", 0L, false)
        }

        // Package visibility is provided by QUERY_ALL_PACKAGES. Check the signer
        // before a random package name can be passed to the root backend.
        var spoofed: PackageInfo? = null
        for (candidate in pm.getInstalledPackages(0)) {
            if (candidate.packageName == NEXT || !spoofedVersion(candidate)) continue
            val signed = try {
                pm.getPackageInfo(candidate.packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES)
            } catch (_: PackageManager.NameNotFoundException) {
                continue
            }
            if (!officialNextSigner(signed)) continue
            if (spoofed == null || signed.longVersionCode > spoofed.longVersionCode ||
                signed.longVersionCode == spoofed.longVersionCode &&
                signed.packageName < spoofed.packageName) {
                spoofed = signed
            }
        }
        if (spoofed != null) {
            return Status(spoofed.packageName, label, spoofed.versionName ?: "unknown",
                spoofed.longVersionCode, true)
        }
        return if (packageName == NEXT_SPOOFED)
            Status(installedPackage, label, "not installed", 0L, false)
        else standardStatus ?: Status(installedPackage, label, "not installed", 0L, false)
    }

    private fun spoofedVersion(info: PackageInfo): Boolean {
        val version = info.versionName ?: return false
        val code = info.longVersionCode
        return code >= 33808L && version.endsWith("-spoofed") &&
                nextVersionAtLeast350(version)
    }

    internal fun nextVersionAtLeast350(name: String): Boolean {
        val match = Regex("^v?(\\d+)\\.(\\d+)\\.(\\d+)(?:[-+].*)?$").matchEntire(name)
            ?: return false
        val (major, minor, patch) = match.destructured
        val m = major.toIntOrNull() ?: return false
        val n = minor.toIntOrNull() ?: return false
        val p = patch.toIntOrNull() ?: return false
        return m > 3 || m == 3 && (n > 5 || n == 5 && p >= 0)
    }

    private fun officialNextSigner(info: PackageInfo): Boolean {
        if (!spoofedVersion(info)) return false
        val signing = info.signingInfo ?: return false
        if (signing.hasMultipleSigners()) return false
        val signers = signing.apkContentsSigners
        if (signers == null || signers.size != 1) return false
        val digest = MessageDigest.getInstance("SHA-256").digest(signers[0].toByteArray())
        val chars = "0123456789abcdef"
        val hex = buildString(digest.size * 2) {
            for (byte in digest) {
                append(chars[(byte.toInt() and 0xff) ushr 4])
                append(chars[byte.toInt() and 0x0f])
            }
        }
        return hex == NEXT_SIGNER_SHA256
    }

    @JvmStatic
    fun problem(context: Context, packageName: String): String? {
        val status = inspect(context, packageName)
        if (status.compatible) return null
        return if (status.installedCode == 0L) {
            "Install the selected ${status.label} manager first ($packageName)"
        } else if (packageName != OFFICIAL) {
            "KernelSU-Next 3.5.0 or newer (33808+) is required; installed ${status.installedVersion} (${status.installedCode})"
        } else {
            "${status.label} ${status.installedVersion} (${status.installedCode}) is not a reviewed manager version for this Galaxy backend"
        }
    }
}
