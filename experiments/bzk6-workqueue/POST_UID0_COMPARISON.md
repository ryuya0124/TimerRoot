# BZK6: compare the post-UID 0 paths

Source review on 2026-12-16. No Galaxy command was run for this comparison.
The target is SM-S948Q / S948QOPS1BZK6. The app's BZK6 run gate stays closed.
Compared snapshots: yoro1836/SamTimer `8cb22cc`,
MocLG/Time-My-Galaxy `6aa6c36`, RiosWesley/SamTimer `4c90361`.

| Project and tested target | How the privileged stage starts | What happens after it starts | Relevance to BZK6 |
| --- | --- | --- | --- |
| This TimerRoot port, S948Q BZK6 | Timer UAF gives a pipe-backed kernel write. It inserts a fabricated `work_struct` into a live `worker_pool.worklist`. | A kernel usermode helper runs UID 0, then an isolated mount binds `ksud` over `logcat` and calls `late-load`. The experimental DFRoot handoff instead loads DFRoot's matching module and invokes its bootstrap. | One run loaded KernelSU, but a later KernelSU-Next run panicked with a worklist corruption report. Success of the downstream loader does not validate the insertion. |
| DFRoot fork, observed stable by the user on S948Q | DirtyFrag arranges for PID 1 `init` to fork and execute `/vendor/bin/insmod`; the child inherits init's broad capability bounding set. | Its module patches Samsung DEFEX gates, handles SELinux, and calls the real `call_usermodehelper_setup` / `call_usermodehelper_exec` APIs. The module overrides the empty static usermode-helper path. Its bootstrap stages the selected daemon, optionally writes `disable` files, and calls the pinned `ksud late-load`. | The loader and bootstrap are reusable only after TimerRoot obtains a context able to load the module. DFRoot does not splice an unlocked worklist. Its stability is consistent with the different kernel handoff, though it does not by itself prove every stage is risk-free. |
| RiosWesley/SamTimer and NanoTurtle1145/root-my-s24, S24-class 6.1.162 | Timer UAF leads to a forged workqueue item and `call_usermodehelper_exec_work`. | A kernel-issued root helper runs the Samsung KSU loader. | This shares the unsafe class of publication on BZK6. S24 success does not validate BZK6 worker-pool layout or concurrency. |
| yoro1836/SamTimer, documented SM-S921N 6.1.162 | Current app calls its `umhpipe` mode. It publishes a fake work item with two 8-byte writes, checking the list between writes. The source also retains a separate fake-credential path. | Its root helper changes to the init SELinux domain, isolates its mount namespace, binds `ksud` over `logcat`, then runs KernelSU-Next `late-load`. | The helper behavior is a useful post-UID 0 reference. Its two-phase publication narrows one race but still does not hold `worker_pool.lock`, so it is not a demonstrated BZK6 fix. The fake-credential path depends on KDP behavior that differs on this build. |
| MocLG/Time-My-Galaxy, per-build payloads | Its `wroot_stage.c` also inserts a fake item into a live worklist after checking for an idle pool. | Its kernel-root helper stages a selected provider and calls `late-load`. It has other credential-swap code. | Similar downstream flow; the reviewed worklist path has the same missing-lock concern. The README makes no verified BZK6 claim. |

## The two independent gaps

1. **Obtaining a suitable execution context.** `uid=0` alone is insufficient. The observed shell bounding set was `00000000008000c0`, which lacks `CAP_SYS_MODULE` and `CAP_SYS_ADMIN`. Re-executing that shell cannot raise capabilities beyond its bounding set. DFRoot starts from an `init` child; the TimerRoot workqueue route starts a genuine kernel usermode helper. Both can reach the module-loading context. The staged `dfroot-handoff.sh` is intended for that kernel helper, not a UID-0 ADB shell.
2. **Entering that context without corrupting the kernel.** The TimerRoot BZK6 branch writes two worklist pointers directly with `user_pipe_write`, without `worker_pool.lock`. The recorded reboot shows `list_del corruption` in `work_grab_pending` while UFS cancels a different work item. The exact concurrent interleaving is not established, but the list is unsafe after that observation. Copying another project's `ksud` script or DFRoot bootstrap does not change this earlier operation.

The BZK6 experiment already reached a genuine UID-0 kernel helper and, on one boot, loaded KernelSU with `su -c id` returning UID 0. That establishes the downstream loader can work on this build. The subsequent panic establishes that the entry method cannot be shipped as is. A different post-UID 0 script will not repair the list.

## Exact publication difference (2026-12-16)

The local BZK6 code validates an idle `events_unbound` pool, prepares a fake
work item and fake pool-workqueue, then writes `{entry, entry}` across the
pool head's `next` and `prev` with one 16-byte `user_pipe_write`. That write
copies `next` before `prev`. A real `queue_work()` between those stores can
observe `next=entry, prev=head`; its insertion or later cancellation can
leave a real item with mismatched neighbors. The observed UFS
`work_grab_pending`/`list_del corruption` is consistent with this schedule.
The kernel trace does not identify the exact interleaving.

Current `yoro1836/SamTimer` invokes its `umhpipe` mode. It uses the real
pool-workqueue and adjusts its counters, then writes `prev` first, checks
`next`, and writes `next` second. This removes the specific `next`-first
intermediate state. It still performs the read and writes outside
`worker_pool.lock`: a real producer can enqueue after the check and before
the first write, so copying this code is a mitigation, not a proven repair.
`MocLG/Time-My-Galaxy` checks for an idle pool and also writes the two head
links directly; it has the same synchronization gap. Differences in fake
versus real pool-workqueue accounting need separate 6.12 review and do not
explain the UFS item's broken list links.

One local failure path was corrected: a short worklist write used to reset
both head links to the empty state. At that point another producer may own
the list, so the reset could orphan its item. The source now leaves the list
untouched and parks the experiment. This removes an unsafe rollback, but
does not make publication safe. The app's BZK6 gate remains closed.

## Manual native run versus app run

The app's preserved `/data/local/tmp/timer-bzk6-app.log` was read through
Tail ADB without changing the device. The installed native binary's SHA-256
is `0aad02ddeb761480d3b7e273f0038ff8ef66e54331519a8a66d0f09e46712491`.
Rebuilding `timer.c` at integration commit `46ee470` with the repository's
NDK flags produces exactly that hash and size (343344 bytes). This fixes the
app run to a known source revision rather than assuming the current source
was installed.

Compared with pre-integration `1bb8d98`, that native revision added
`SIGTERM`/`SIGHUP`/`SIGINT` ignores and `setsid()` before the exploit, stops
its helper loops after insertion, detects a loader failure, and reports an
already-live KernelSU control channel separately. It did **not** change
the 16-byte worklist insertion. The app used Shizuku's shell service and
selected KernelSU-Next; the successful separate run used an ADB shell and
the official KernelSU pair. The direct-run success log was not retained in
the reviewed files, so its exact worker-pool occupancy cannot be compared.

In the retained manual attempt log, the pool had 7 workers and 7 idle just
before insertion, and the fake work was consumed before readback. That
attempt's loader failed, so it is **not** the separate successful run. In
the app log, the pool had 5 workers and 4 idle. The last native record is
`umh worklist insertion verified`; neither consumption nor the parent's
`KERNELSU_PROOF_VALIDATED` cleanup marker appears. This is consistent with
more queue activity during the app run, but does not establish whether the
app wrapper, the different module, or ordinary background work caused it.
The unchanged insertion algorithm is the demonstrated common risk.

The BZK6 experiment now rejects a pool unless **all** workers are idle at
both snapshots. It would have refused the preserved 5/4 app-run state and
accepted the retained 7/7 manual-attempt state. This is a bounded preflight
correction based on observed conditions, not a solution to a producer that
queues immediately after the final snapshot. The app gate remains closed.

## Bounded physical proof (2026-12-16)

One `umhproof` run on `SM-S948Q / S948QOPS1BZK6` reached a genuine kernel
usermode helper: the proof file reported UID 0 and `u:r:kernel:s0`, and the
native process printed `ROOT_PROOF_VALIDATED` before exiting successfully.
The `events_unbound` pool was fully idle (5 of 5 workers) at the checked
snapshots. Immediate post-run checks found the same boot ID
(`83daf8b7-4c75-45b9-be70-f18ec0ff6981`), SELinux Enforcing, unchanged
`system_server` and SystemUI PIDs, and tracefs disabled with no triggers.
This run did not load KernelSU or establish that the unlocked worklist
insertion is stable. No second UAF attempt was made.

The TailADB shell's cpuset allowed CPUs `0-1,4-5`, excluding the native
experiment's required CPUs 2 and 3. Its earlier trace probe failed before
the UAF with no page event pairs. The normal wireless ADB shell allowed
CPUs `0-7`; its `ids` probe found 1,029 pairs, and the proof run used this
transport. The native preflight now checks CPU affinity and rejects a shell
that cannot run the required CPUs before entering the exploit path. A later
TailADB transfer attempt failed because the transport was offline; it did
not run another probe. LAN ADB also became unavailable temporarily. On
reconnection, the phone had a new boot ID
(`36807f9d-54a5-486a-948d-a5807be61dbd`). Its reported boot reason was
`reboot,_(uid:_0_pid:_12010_processname:_app_process)`. The user confirmed
they had normally rebooted the phone. This is not evidence of a delayed
kernel panic from the proof run. SELinux was Enforcing and both system
services were running on the new boot. The proof file and temporary native
binary were removed after reconnection. The proof confirms one successful
UID-0 handoff, not sustained stability or KernelSU loading.

The app waits for `KERNELSU_PROOF_VALIDATED` before returning success from
`runBzk6()`. SusFS activation is later in `MainActivity`. Since the marker
is absent, the preserved app log does not support attributing the panic to
SusFS activation. A manager or UI reporting that KernelSU loaded only
establishes the module began running; it does not mean the native parent
finished restoring its pipe and SELinux state.

Later BZK6 testing replaced the shared-worklist route with a PTY-owned work
item. That route reached `KERNELSU_CONTROL_VALIDATED` only after the native
parent restored its temporary PTY, SELinux, and pipe changes. The installed
app then checks `su` and the selected DFRoot daemon. The paragraph above
describes the earlier run and its older success marker.

A possible different handoff is to change a work item that a user-owned
kernel object queues through the normal API. The BZK6 BTF was checked for
this: `tty_struct.hangup_work` is at `0x278` in a `0x2f8` object, and a
`subprocess_info` needs `0x60` bytes from that point. Although it fits,
the payload overlaps the TTY's `disc_data`, `files_lock`, `tty_files`, and
`SAK_work`. PTY close also reinitializes `hangup_work` before queuing the
release callback. Replacing that callback is therefore not a safe fix.
Other user-controlled work items require the same lifetime, overlap, and
normal-queue checks before considering a device attempt.

## Port direction

- Keep BZK6 blocked in the app until the kernel-to-userspace transition avoids unlocked live-list publication or has a proven, target-specific synchronization mechanism. A double write and an idle-pool snapshot are insufficient proof.
- Preserve DFRoot's verified sequence **after** such a transition: matching module/daemon pair; Samsung DEFEX and SELinux handling in the module; staged `.ksud-stage`; selected manager; `late-load` result and KernelSU live check. Do not treat an exit code or UI badge alone as proof.
- Treat fake-credential modes separately. A UID-0 credential that lacks full capabilities or is rejected by KDP does not substitute for the kernel helper. The S24/S921N paths require fresh BZK6 evidence.
- Before any later physical attempt, check the exact build, capability mask, SELinux context, original worklist state, and recovery path. No attempt is authorized by this document.

## Source pointers

- Local: `experiments/bzk6-workqueue/timer.c` (worklist publication), `dfroot-handoff.sh`, and `README.md` (run history and panic interpretation).
- Local DFRoot sibling: `app/src/main/jni/libcxx.S`, `lkm/dfroot.c`, `app/src/main/jni/bootstrap.c`.
- [RiosWesley/SamTimer](https://github.com/RiosWesley/SamTimer), [NanoTurtle1145/root-my-s24](https://github.com/NanoTurtle1145/root-my-s24), [yoro1836/SamTimer](https://github.com/yoro1836/SamTimer), [MocLG/Time-My-Galaxy](https://github.com/MocLG/Time-My-Galaxy).
