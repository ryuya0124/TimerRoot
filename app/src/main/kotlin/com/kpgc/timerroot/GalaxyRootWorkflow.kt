package com.kpgc.timerroot

import android.content.Context
import java.util.function.Consumer

/** App-side preparation and execution. The kernel primitive remains native. */
object GalaxyRootWorkflow {
    data class RunResult(
        val ready: Boolean,
        val samsung: Boolean,
        val output: String,
        val rootOpen: Boolean,
    )

    @JvmStatic
    fun prepareManual(context: Context, service: IUserService, log: Consumer<String>): String {
        service.setManagerPackage(AutoRoot.s948qManager(context))
        val installed = service.installForce(context.packageCodePath)
        log.accept(installed)
        if (installed.startsWith("installed")) {
            val target = service.run("target").trim()
            log.accept(target)
            if (!target.contains("target=lynx")) {
                log.accept("rejected: bundled binary is not built for this kernel")
            }
        }
        return installed
    }

    /** Called only after the user's manual Run confirmation. */
    @JvmStatic
    fun run(context: Context, service: IUserService, log: Consumer<String>): RunResult {
        log.accept("checking bundled timer, profiles and backend")
        val ready = GalaxyRunPreflight.prepare(context, service)
        log.accept(ready.message)
        if (!ready.ok) return RunResult(false, ready.samsung, ready.message, false)

        service.setSamsungMode(ready.samsung)
        try {
            log.accept(service.captureDebugLog())
        } catch (e: Exception) {
            log.accept("device probe failed: $e")
        }
        val output = service.openRoot()
        log.accept(output)
        val rootOpen = output.startsWith("root shell ready") ||
            output.contains("root shell already open")
        return RunResult(true, ready.samsung, output, rootOpen)
    }

    @JvmStatic
    fun activateSusfsAfterRoot(context: Context, service: IUserService,
                               log: Consumer<String>): Boolean {
        if (!AutoRoot.susfsEnabled(context) || !SusfsSupport.supported()) return false
        return try {
            log.accept(SusfsSupport.activate(context, service))
            true
        } catch (e: Exception) {
            log.accept("SusFS activation needs attention: ${e.message}")
            false
        }
    }
}
