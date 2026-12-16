# BZK6: compare the post-UID 0 paths

Source review on 2026-12-16. No Galaxy command was run for this comparison.
The target is SM-S948Q / S948QOPS1BZK6. The app's BZK6 run gate stays closed.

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

## Port direction

- Keep BZK6 blocked in the app until the kernel-to-userspace transition avoids unlocked live-list publication or has a proven, target-specific synchronization mechanism. A double write and an idle-pool snapshot are insufficient proof.
- Preserve DFRoot's verified sequence **after** such a transition: matching module/daemon pair; Samsung DEFEX and SELinux handling in the module; staged `.ksud-stage`; selected manager; `late-load` result and KernelSU live check. Do not treat an exit code or UI badge alone as proof.
- Treat fake-credential modes separately. A UID-0 credential that lacks full capabilities or is rejected by KDP does not substitute for the kernel helper. The S24/S921N paths require fresh BZK6 evidence.
- Before any later physical attempt, check the exact build, capability mask, SELinux context, original worklist state, and recovery path. No attempt is authorized by this document.

## Source pointers

- Local: `experiments/bzk6-workqueue/timer.c` (worklist publication), `dfroot-handoff.sh`, and `README.md` (run history and panic interpretation).
- Local DFRoot sibling: `app/src/main/jni/libcxx.S`, `lkm/dfroot.c`, `app/src/main/jni/bootstrap.c`.
- [RiosWesley/SamTimer](https://github.com/RiosWesley/SamTimer), [NanoTurtle1145/root-my-s24](https://github.com/NanoTurtle1145/root-my-s24), [yoro1836/SamTimer](https://github.com/yoro1836/SamTimer), [MocLG/Time-My-Galaxy](https://github.com/MocLG/Time-My-Galaxy).
