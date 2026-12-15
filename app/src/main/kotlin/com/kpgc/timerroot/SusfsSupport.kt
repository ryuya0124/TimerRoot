package com.kpgc.timerroot

import android.content.Context
import android.os.Build
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

/** Boot-local SusFS 2.4.0 loader, paired with the reviewed Galaxy drivers. */
object SusfsSupport {
    private const val MODULE_SHA = "214599271eae4c6151ab13ddd4ea46b8608b1cb976082596e460e4676e09b728"
    private const val LOADER_SHA = "6c7432cd50c1de0e0337d754871082687267c8f02f57bd05f7c445cb8a6a0b3c"
    private const val STATUS_SHA = "61615ab342beb593d3132e46a72f0c4b2a4b5cc81843d9ff1e983dcfddda465d"
    private val requiredFeatures = setOf(
        "CONFIG_KSU_SUSFS_SUS_PATH", "CONFIG_KSU_SUSFS_SUS_MOUNT",
        "CONFIG_KSU_SUSFS_SUS_KSTAT", "CONFIG_KSU_SUSFS_SPOOF_UNAME",
        "CONFIG_KSU_SUSFS_ENABLE_LOG", "CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS",
        "CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG",
        "CONFIG_KSU_SUSFS_OPEN_REDIRECT", "CONFIG_KSU_SUSFS_SUS_MAP",
    )

    @JvmStatic
    fun supported(): Boolean = Build.MODEL == "SM-S948Q" &&
        Build.VERSION.INCREMENTAL == "S948QOPS1BZK6"

    private fun sha(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
        .digest(bytes).joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun checked(file: File, expected: String): File {
        check(file.isFile && sha(file.readBytes()) == expected) {
            "SusFS bundle integrity check failed: ${file.name}"
        }
        return file
    }

    private data class Reply(val exit: Int, val output: String)

    private fun rootCommand(context: Context, command: String, seconds: Long,
                            service: IUserService?): Reply {
        if (service != null) {
            val output = service.execSu(command)
            val failed = output.startsWith("execRoot failed") ||
                output.startsWith("su is not available")
            return Reply(if (failed) 1 else 0, output.takeLast(16_000))
        }
        val log = File(context.cacheDir, "susfs-command.log")
        val process = ProcessBuilder("/system/bin/su", "-c", command)
            .redirectErrorStream(true).redirectOutput(log).start()
        if (!process.waitFor(seconds, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            error("SusFS command timed out; check status after reboot")
        }
        return Reply(process.exitValue(), log.readText().takeLast(16_000))
    }

    private fun status(context: Context, tool: File, service: IUserService?): JSONObject {
        val reply = rootCommand(context, tool.absolutePath, 15, service)
        val json = reply.output.lineSequence().lastOrNull { it.trim().startsWith("{") }
            ?: error("SusFS status unavailable: ${reply.output}")
        return JSONObject(json).also { check(it.getInt("schema") == 1) }
    }

    private fun active(data: JSONObject): Boolean {
        if (!data.getBoolean("available")) return false
        val queries = data.getJSONObject("queries")
        for (key in listOf("version", "variant", "features")) {
            val query = queries.getJSONObject(key)
            if (!query.getBoolean("terminated") || query.getLong("syscall") != 0L ||
                query.getInt("error") != 0) return false
        }
        if (!data.getString("version").matches(Regex("v?2\\.\\d+\\.\\d+")) ||
            data.getString("variant").isEmpty()) return false
        val array = data.getJSONArray("features")
        val features = (0 until array.length()).map { array.getString(it) }.toSet()
        return features.containsAll(requiredFeatures)
    }

    @JvmStatic
    fun isActive(context: Context, service: IUserService?): Boolean {
        return runCatching { readActive(context, service) }.getOrDefault(false)
    }

    /** Throws when the state cannot be read; unknown is never treated as inactive. */
    @JvmStatic
    fun readActive(context: Context, service: IUserService?): Boolean {
        check(supported()) { "SusFS status is only available for SM-S948Q / BZK6" }
        val tool = checked(File(context.applicationInfo.nativeLibraryDir,
            "librmgususfs_status.so"), STATUS_SHA)
        return active(status(context, tool, service))
    }

    /** Returns after the status helper confirms every required SusFS feature. */
    @JvmStatic
    fun activate(context: Context, service: IUserService?): String {
        check(supported()) { "This SusFS module is only for SM-S948Q / BZK6" }
        val nativeDir = context.applicationInfo.nativeLibraryDir
        val loader = checked(File(nativeDir, "librmgususfs_loader.so"), LOADER_SHA)
        val statusTool = checked(File(nativeDir, "librmgususfs_status.so"), STATUS_SHA)
        val identity = rootCommand(context, "id -u; id -Z; uname -r", 15, service)
        check(identity.exit == 0 && identity.output.startsWith("0\n")) {
            "Grant Galaxy TimerRoot superuser access first: ${identity.output}"
        }
        val rootContext = identity.output.lineSequence()
            .firstOrNull { it.matches(Regex("u:r:[A-Za-z0-9_]+:s0")) }
            ?: error("Root SELinux context unavailable")
        val before = status(context, statusTool, service)
        if (active(before)) return "SusFS is already active"
        check(!before.getBoolean("available")) {
            "SusFS is partially active; refusing another load: $before"
        }
        val queries = before.getJSONObject("queries")
        for (key in listOf("version", "variant", "features")) {
            val query = queries.getJSONObject(key)
            check(query.getBoolean("terminated") && query.getLong("syscall") == -22L) {
                "SusFS state is partial or unknown; refusing another load: $before"
            }
        }
        val bytes = context.assets.open("susfs/susfs_guard_lkm.ko").use { it.readBytes() }
        check(sha(bytes) == MODULE_SHA) { "SusFS module hash mismatch" }
        val module = File(context.filesDir, "susfs_guard_lkm.ko")
        module.writeBytes(bytes)
        checked(module, MODULE_SHA)
        val command = "${loader.absolutePath} ${module.absolutePath}" +
            " uname_spoof_enabled=0 hide_modules=kernelsu,susfs_guard_lkm,nomount" +
            " priority_auto_root=1 priority_appid=${context.applicationInfo.uid % 100000}" +
            " su_ctx=$rootContext or_su_ctx=$rootContext avc_su_ctx=$rootContext"
        val load = rootCommand(context, command, 60, service)
        val after = status(context, statusTool, service)
        check(load.exit == 0 && active(after)) {
            "SusFS did not activate; loader exit=${load.exit} output=${load.output} status=$after"
        }
        return "SusFS active: ${after.getString("version")} (${after.getString("variant")})"
    }
}
