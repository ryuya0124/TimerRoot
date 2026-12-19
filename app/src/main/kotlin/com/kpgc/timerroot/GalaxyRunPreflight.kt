package com.kpgc.timerroot

import android.content.Context

/** Idempotent preparation and read-only gates before the native TimerRoot stage. */
object GalaxyRunPreflight {
    data class Result(val ok: Boolean, val message: String, val samsung: Boolean)

    /** The PTY-owned work item route passed the BZK6 UID 0 and KSU checks. */
    private fun bzk6WorkqueueReady(): Boolean = true

    @JvmStatic
    fun prepare(context: Context, service: IUserService): Result {
        val galaxy = AutoRoot.isS948QBzk6()
        val selectedManager = AutoRoot.s948qManager(context)
        service.setManagerPackage(AutoRoot.s948qActualManager(context))
        if (galaxy) {
            if (!bzk6WorkqueueReady()) return Result(false,
                "BZK6 PTY handoff is unavailable in this build.",
                true)
            // The workqueue route has its own exact-build identity check and
            // does not consume a generic or pinned conf from the older timer.
            service.setProfileOverride(null)
            service.setSamsungMode(true)
            val managerProblem = GalaxyBackendPolicy.problem(context, selectedManager)
            if (managerProblem != null) return Result(false, managerProblem, true)
            if (service.ksuActive()) return Result(false,
                "KernelSU is already active. Reboot fully before testing another backend.", true)
            val stagingProblem = TimerBackendStaging.prepare(context, selectedManager,
                AutoRoot.s948qActualManager(context))
            if (stagingProblem != null) return Result(false, stagingProblem, true)
            val installed = service.prepareBzk6(context.packageCodePath)
            return Result(installed.startsWith("installed BZK6"), installed, true)
        }
        val samsung = service.isSamsungMode
        if (samsung) {
            val problem = AutoRoot.samsungManagerProblem(context)
            if (problem != null) return Result(false, problem, samsung)
        }
        val installed = service.install(context.packageCodePath)
        if (!installed.startsWith("installed")) return Result(false, installed, samsung)
        val catalog = KernelProfiles.parse(service.listProfiles())
            ?: return Result(false, "Preparation could not read kernel profiles", samsung)
        val profile = listOfNotNull(catalog.selected(), catalog.automatic())
            .firstOrNull { it.matchesKernel }
            ?: return Result(false, "No matching profile for this kernel and manager", samsung)
        return Result(true, "$installed; profile=${profile.name}; checks passed", samsung)
    }
}
