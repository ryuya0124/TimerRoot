# SM-S948Q / BZK6 TimerRoot port

The [QEMU check](s948q-bzk6-qemu.md) records where the unchanged factory
kernel stops before TimerRoot can run in a virtual machine.

This is a Galaxy-specific development branch based on
[Chillet's Laboratory](https://github.com/MVN123123123123123/chillets-laboratory),
itself a TimerRoot fork. The existing arrows/M08 branch is left as Git history.
The first TimerRoot attempt on the S26 Ultra stopped during base calibration,
before the UAF trigger. The BZK6 profile is packaged under `conf/samsung/`.
The original credential-write route caused a Samsung KDP kernel panic. A
separate workqueue route reached KernelSU and a UID 0 `su` shell on the exact
BZK6 build. A subsequent app run loaded KernelSU-Next but panicked when a
concurrent work item encountered a corrupted list. That shared-worklist
route remains disabled. A new route queues a PTY-owned work item through
the kernel's normal PTY write path. On a later clean boot the app used it to
load KernelSU-Next, and `su -c id` returned UID 0 in `u:r:ksu:s0` with
SELinux Enforcing. The first app run displayed a false failure because its
Java caller stopped checking `su` as soon as the native process exited;
the caller now verifies the live KernelSU control version after the native
cleanup marker. A third clean-boot app test recorded `SUCCEEDED` without a
Superuser grant for TimerRoot itself; that grant is needed only for later
root-dependent app actions.

## Exact target and provenance

- Device: SM-S948Q, Android 17, build `S948QOPS1BZK6`, November 2026 patch.
- Kernel: `6.12.69-android16-6-p342046c-abogkiS948QOPS1BZK6-4k`.
- `boot_a` was read, not written. Its SHA-256 is
  `196a2317520fd2ae8a78f70032b69929945e5b56a27022165914d4c9f2ed4b59`.
- Decompressed Image SHA-256:
  `92c0067f3452e6a5310c1039309af5c5514e0f6c6ba2c5215c8844f4a0659468`.
- BTF SHA-256:
  `7d4fbe71f89120ff6c6d5b98b1d3b340d4a3521c5d4639e1dacddfa3f2c24bf3`.
- The live symbol snapshot was collected after temporarily setting
  `kptr_restrict` to 0 with a watchdog. It was restored and read back as 2.
  The boot command line contains `nokaslr`; `_text` was
  `0xffffffc080160000`. These are properties of this boot and image, not
  substitutes for a later firmware identity check.

## Static result

The Image's `begin_new_exec` calls `exec_task_namespaces` at
`0xffffffc080532df0` and `posix_cpu_timers_exit` at
`0xffffffc080533034`. The latter still comes after the former, whereas the
CVE-2026-98260 fix moves cleanup immediately after `de_thread`, before that
failure path ([Linux CVE announcement](https://lists.openwall.net/linux-cve-announce/2026/10/06/118)).
This is evidence that the relevant fix is absent in this Image;
it does not establish exploit reliability.

The Image, BTF, and `/proc/slabinfo` agree on the candidate profile's main
layout: `task_struct.cred=0x900`, `sizeof(task_struct)=0x1440`,
`task_struct` slab object `0x1640`, `sizeof(cred)=0xb8`, `cred` slab object
`0xc0`, and `k_itimer` slab object `0x100`. Disassembly identifies the normal
timer allocation return site `0xffffffc0804de07c` and the normal task
allocation return site `0xffffffc080324584`; allocation-tag alternate paths
exist at `0xffffffc0804de0f4` and `0xffffffc080324f50`.

`get_task_creds` disassembly references `creds_fast_hash` at
`0xffffffc082b934e0` with direct PID indexing up to `0x8000`. The live LSM
order is `capability,landlock,safesetid,selinux,bpf`, and the Image's
`landlock_blob_sizes` reserves eight cred bytes before SELinux. This supports
the SELinux cred blob offset `0x8`.

## Live checks on the same firmware

With the existing DFRoot root, an isolated tracefs instance recorded 32
ordinary `timer_create` calls and eight ordinary child process creations.
All 32 timers allocated at `alloc_posix_timer+0x24/0xa8` with a 256-byte
request and allocation, matching `timer_site=0xffffffc0804de07c`.
All eight process copies allocated the 5696-byte task object at
`copy_process+0x158/0x11ec`, matching
`copy_process_low21=0x124584`. Eight `prepare_creds+0x2c/0x1ac`
allocations requested 184 bytes and received 192, matching the profile's
`cred_req` and `cred_alloc`. The trace instance was removed afterward and
`kptr_restrict` remained 2. This was ordinary timer and fork activity; it
did not exercise the UAF.

The candidate binary was run in `target` and `selfcheck` modes, without an
exploit mode. It reported the exact kernel, 4096-byte pages, Samsung mode,
protocol 3, and `target=lynx`; all selfcheck invariants passed. The
SELinux cred blob offset remains inferred from the Image's LSM layout,
not independently read from live cred memory.

## First attempt and runtime address correction

On 2026-12-15 the first manual `fake` attempt, then one retry on the same
boot, stopped at base calibration. Neither reached the UAF. The timer
allocation call site was `0xffffffc08047e07c`, while the profile's static
reference is `0xffffffc0804de07c`: a `-0x60000` offset. The phone still
reported `nokaslr`; the source of this runtime offset has not been established.
The earlier live trace verified the timer *function and allocation size*,
but its absolute address was only valid for that earlier boot.

The exact BZK6 path now records a harmless child fork in the same calibration
trace. It accepts a timer site shift only if a dominant timer allocation
site and the task allocation site agree on that shift. On this boot it saw
512 timer allocations at `0xffffffc08047e07c` and the task allocation at
`0xffffffc0802c4584`. Both imply `-0x60000`; the derived direct-map base was
`0xffffff7f80000000`. The new read-only `calibrate` mode passed for the Next
and official KernelSU profiles, with 488 and 456 base votes respectively.
The subsequent `fake` path passed this calibration, but did not yield root.

## Second attempt: Samsung KDP panic

On 2026-12-15 the second manual attempt reached `cred writes landed, waking
child`. The phone then stopped responding and rebooted. The captured Samsung
last-kmsg records `Kernel panic - not syncing: KDP CRED PROTECTION VIOLATION`
in the child `exe` process, with `security_integrity_current` reached through
`security_file_release` and `__arm64_sys_close`. This directly ties the reboot
to KDP credential protection, not memory pressure. The later Samsung worker
setup did not run. No KernelSU backend was loaded by this attempt.

That credential-write route remains unused. The BZK6 application now selects
the separate workqueue route.

## Follow-up on a fresh boot: ordinary credential write

An experimental `samsung-real` route was tested once on a later boot
(`d2f3758c-69c0-41e8-94fe-d58135d73cb6`). It did not attach a fake
credential to the task, and it did not trigger the earlier KDP panic. Its
read-only calibration agreed on a `-0x110000` runtime text shift. The
SELinux, DEFEX hash, and securebits write stages reported completion, but
six writes aimed at the leaked credential's UID field left the child at
UID 2000. No KernelSU backend was loaded. The attempted route is isolated on
`galaxy-bzk6-realcred-candidate` and is absent from the installed APK.

The candidate leaked a `prepare_creds` allocation in the ordinary `cred`
cache. On this exact build, `/proc/slabinfo` reports 192-byte `cred` objects
and separate 256-byte `cred_jar_ro` objects. The Image has
`prepare_ro_creds`, which allocates a protected credential for the exec path.
The observed UID remaining 2000 is consistent with the live task using this
protected credential instead of the leaked ordinary allocation. The live
child's `task->cred` pointer was not read directly, so this last link remains
an inference. Retrying the same UID writes without establishing that pointer
would not be a justified fix.

The phone was then normally rebooted. ADB readback on boot
`25ef2655-4fcd-482d-b0d4-eeff0449b290` showed boot completion,
SELinux `Enforcing`, and shell UID 2000. This verifies that the failed
attempt did not run on an uncleared boot and that its temporary permissive
state was cleared by the reboot.

The app now runs this calibration before the native exploit and keeps a
boot-ID-keyed attempt record. After a native attempt fails or is interrupted,
the primary UI disables Run until a full device reboot, including after app
process death. The first failed boot was imported from the native log.

## Samsung backend

The branch retains the upstream diabl0w Samsung backend for its existing
profiles. On this exact `SM-S948Q` build, the user can select one of two
reviewed manager/backend pairs. The KernelSU-Next backend originated from
[Root My Galaxy Ultra 1.4.18](https://github.com/xorpix/Root-My-Galaxy-Ultra/releases/tag/1.4.18)
and SHA-256 is
`fa15ff4226cf972396810f7d2d949c817b9dc459e2cf12793cc7a161c0f58c59`.
Its manager is `com.rifsxd.ksunext`, version code 33763 or 33764. The
official KernelSU backend was copied from the paired DFRoot backend; SHA-256
is `ab76887f0e45cf68ed886897950493fad6a131693820eec55f6c58ebc355fe95`.
Its manager is `me.weishu.kernelsu`, version code 32767 or 32772. The APK
checks the installed manager before execution and uses separate profiles
whose `samsung_package` values match each manager. The native code also
accepts the selected package. Both managers were detected on the test phone,
and the corresponding `ksud` hash was verified after switching and preparing
each option. The official KernelSU pair was exercised through the BZK6
workqueue experiment and returned a working `su` shell. The Next pair was
loaded by the app, but that boot ended in the worklist panic described below.

The optional SUSFS Guard 2.4.0 module and its loader/status helpers were
copied from DFRoot. Their SHA-256 hashes are checked before use. On the
test phone, SUSFS had already been loaded by DFRoot; Galaxy TimerRoot's Kotlin
status query correctly reported it active and disabled the activation button.
Galaxy TimerRoot itself has not yet loaded this module after its own root run.

The new primary UI and Galaxy workflow are Kotlin/Material 3. The existing
Java service and native exploit remain in place. The BZK6 manual workflow
checks the exact device, kernel, and selected manager. The workqueue code is
integrated, but manual and automatic execution are paused pending a safe
worklist insertion method.

## Workqueue route

Both credential-write paths failed on this build. The workqueue route avoids
assuming that a `prepare_creds` allocation is the child's live credential.

The implemented path is a kernel workqueue usermode helper, avoiding the
child credential write. A public Samsung 6.1 sample cannot be reused with its hard-coded
offsets: BZK6 BTF gives `workqueue_struct.dfl_pwq=0xc0` instead of `0x110`,
`pool_workqueue.nr_active=0x60` instead of `0x5c`, and
`subprocess_info.complete=0x20` instead of `0x30`. The implementation and
physical run are recorded in [the BZK6 experiment](../experiments/bzk6-workqueue/README.md).

The 2026-12-16 app run selected KernelSU-Next and briefly reported KernelSU
active. The next boot's `dumpstate_latest_lastkmsg` records `list_del
corruption` in `work_grab_pending` while UFS cancelled another work item.
Its `prev` was the same worker-pool list head (`0xffffff8002479428`) that
TimerRoot had overwritten. A readback of an empty list before insertion did
not protect against another producer enqueuing concurrently. Beta 2 blocks
BZK6 execution in the UI, preflight, and shell service.

`tools/galaxy-profile` reproduces the Image/BTF/kallsyms call-order and layout
checks in Go. The raw firmware files and full symbol snapshot remain outside
the repository.
