package com.kpgc.timerroot

import android.content.Context

/** Idempotent preparation and read-only gates before the native TimerRoot stage. */
object GalaxyRunPreflight {
    data class Result(val ok: Boolean, val message: String, val samsung: Boolean)

    @JvmStatic
    fun prepare(context: Context, service: IUserService): Result {
        val galaxy = AutoRoot.isS948QBzk6()
        val selectedManager = AutoRoot.s948qManager(context)
        service.setManagerPackage(selectedManager)
        val samsung = service.isSamsungMode
        if (galaxy) {
            return Result(false,
                "BZK6 root execution is paused: the previous fake-credential run caused a Samsung KDP kernel panic after the child was woken.",
                samsung)
        }
        if (galaxy && !samsung) {
            return Result(false, "This Galaxy profile requires Samsung mode", samsung)
        }
        if (samsung) {
            val problem = AutoRoot.samsungManagerProblem(context)
            if (problem != null) return Result(false, problem, samsung)
        }
        if (galaxy && service.ksuActive()) {
            return Result(false,
                "KernelSU is already active. Reboot fully before testing another backend.", samsung)
        }
        val installed = if (galaxy) service.installForce(context.packageCodePath)
            else service.install(context.packageCodePath)
        if (!installed.startsWith("installed")) return Result(false, installed, samsung)
        val catalog = KernelProfiles.parse(service.listProfiles())
            ?: return Result(false, "Preparation could not read kernel profiles", samsung)
        val profile = listOfNotNull(catalog.selected(), catalog.automatic())
            .firstOrNull { it.matchesKernel && (!galaxy || it.samsungPackage == selectedManager) }
            ?: return Result(false, "No matching profile for this kernel and manager", samsung)
        if (galaxy) {
            val target = service.run("target")
            if (!target.contains("target=lynx") || !target.contains("samsung=1") ||
                !target.contains("kernel=${catalog.runningRelease}")) {
                return Result(false, "Timer binary identity check failed: ${target.takeLast(500)}", samsung)
            }
            val selfcheck = service.run("selfcheck")
            if (!selfcheck.contains("[selfcheck] ok (0 failures)") ||
                selfcheck.contains("[selfcheck] FAIL")) {
                return Result(false, "Timer profile selfcheck failed: ${selfcheck.takeLast(800)}", samsung)
            }
            val calibration = service.run("calibrate")
            if (!calibration.contains("[calibrate] ok")) {
                return Result(false,
                    "Runtime calibration failed before the exploit: ${calibration.takeLast(1_200)}",
                    samsung)
            }
        }
        return Result(true, "$installed; profile=${profile.name}; checks passed", samsung)
    }
}
