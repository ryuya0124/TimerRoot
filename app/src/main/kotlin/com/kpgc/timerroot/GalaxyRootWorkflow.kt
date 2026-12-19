package com.kpgc.timerroot

import android.content.Context
import java.io.File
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
        service.setManagerPackage(AutoRoot.s948qActualManager(context))
        if (AutoRoot.isS948QBzk6()) {
            val stagingProblem = TimerBackendStaging.prepare(context,
                AutoRoot.s948qManager(context), AutoRoot.s948qActualManager(context))
            if (stagingProblem != null) {
                log.accept(stagingProblem)
                return stagingProblem
            }
            val staged = service.prepareBzk6(context.packageCodePath)
            log.accept(staged)
            return staged
        }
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
    fun run(context: Context, service: IUserService, log: Consumer<String>,
            stage: Consumer<String>): RunResult {
        val previous = GalaxyRunState.status(context)
        if (previous.phase != GalaxyRunState.Phase.READY) {
            return RunResult(false, false,
                "A native attempt already ran in this boot. Reboot the device before retrying.", false)
        }
        stage.accept("preparing")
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
        if (!GalaxyRunState.claim(context)) {
            return RunResult(false, ready.samsung,
                "Could not claim this boot for one native attempt", false)
        }
        stage.accept("running")
        // Both the BZK6 DFRoot handoff and the generic Samsung endgame expose
        // a /dev marker only while the first stock-context media scan runs.
        val mediaWatcher = if (ready.samsung) Thread {
            var showingMedia = false
            try {
                while (!Thread.currentThread().isInterrupted) {
                    val dfScan = File("/dev/dfm7").exists() &&
                        !File("/dev/dfm8").exists() &&
                        !File("/dev/dfmw2").exists()
                    val media = dfScan || File("/dev/timer-media-cache-running").exists()
                    if (media != showingMedia) {
                        showingMedia = media
                        stage.accept(if (media) "media_cache" else "running")
                    }
                    Thread.sleep(500)
                }
            } catch (_: InterruptedException) {
                // The run has finished.
            }
        }.also { it.start() } else null
        val output = try {
            if (AutoRoot.isS948QBzk6()) service.runBzk6() else service.openRoot()
        } catch (e: Exception) {
            GalaxyRunState.finish(context, false, e.toString())
            throw e
        } finally {
            mediaWatcher?.interrupt()
        }
        stage.accept("checking_result")
        log.accept(output)
        val rootOpen = output.startsWith("root shell ready") ||
            output.contains("root shell already open")
        val reason = if (output.contains("no call_site has low21")) "timer_site_wrong"
            else if (rootOpen) "" else output.takeLast(500)
        GalaxyRunState.finish(context, rootOpen, reason)
        return RunResult(true, ready.samsung, output, rootOpen)
    }

}
