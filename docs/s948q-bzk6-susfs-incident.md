# SM-S948Q / BZK6: SUSFS automatic activation test

2026-12-20, Galaxy S26 Ultra, `S948QOPS1BZK6`, KernelSU-Next UAPI 7. Evidence was extracted from the local Samsung lastkmsg archive inside a bugreport. Keep the bugreport private; it contains device data.

## Activation

- Before the fix, the Shizuku user service reported `su is not available (is KernelSU loaded?)` for SUSFS status, while ADB `su -c id` returned uid 0 in `u:r:ksu:s0`. KernelSU profiles for `com.kpgc.timerroot` and `com.android.shell` both had `allow_su: true`.
- The user service had a separate mount namespace from the app/ADB shell. Moving the SUSFS status and loader calls to the app process made the existing grant usable.
- At 04:46:25, the app log reported `SusFS active: v2.4.0 (GKI-LKM)`. Read-only `ksud susfs version`, `variant`, and `features` returned `v2.4.0`, `GKI-LKM`, and the required features. The loader was invoked only once. The boot ID was `ddec94aa-061c-42be-8888-1e48db48b682`.

## Unexpected restart

- Around 04:48:49, ADB and LAN connectivity dropped. The next boot ID was `1b8bdef6-6008-484a-93e9-886e217d7f01`; temporary root was gone. Samsung DropBox recorded `SYSTEM_LAST_KMSG_45_20261220_044849_KP`.
- The readable DropBox entry contained bootloader output. The nested `FS/log/dumpstate_latest_lastkmsg.log.gz` entry of the Android bugreport is actually a ZIP; its `dumpstate_lastkmsg.lst` contains the kernel trace. The crash at uptime 1873.043 seconds is `rb_next+0x3c/0x54` from `posix_cpu_timers_exit`, `release_task`, `wait_consider_task`, and `kernel_wait4`, in `init` (PID 1). The invalid pointer was `0000007a3048c318`.
- At uptime 1873.013, `init` processed `sys.usb.config=none`, sent `SIGKILL` to the `adbd` service process group (service PID 7781), and then reported that PID 3558 received `SIGKILL`. The preserved `/data/local/tmp/timer-bzk6-app.log` identifies PID 3558 as the TimerRoot process from 04:18:31. Its last lines say `held-zombie holder protected uid=0 euid=0 oom_score_adj=-1000` and `PTY proof done; failed-plant zombies held -- parking without reap`. The panic followed roughly 30 ms after the `adbd` kill message.
- `experiments/bzk6-workqueue/timer.c` explicitly keeps failed-plant zombies unreaped and documents that terminating the holder makes `init` reap their stale timerqueue nodes. It calls `setsid()` and ignores catchable termination signals, but Android `init` kills service descendants through the process cgroup, including with `SIGKILL`; `setsid()` and `oom_score_adj=-1000` cannot protect this holder from that action. The direct failure chain is therefore strongly supported: USB mode change -> `adbd` cgroup kill -> holder PID 3558 killed -> stale timer node reaped -> panic. The lastkmsg does not identify which individual child supplied the invalid node.
- Samsung's `history_of_auto_comment.txt` also records prior `rb_next+0x3c/0x54` / `timerqueue_del+0x38/0x74` panics at reset counters 42, 41, and 38. This failure existed before the SUSFS load. In the current trace `susfs_guard_lkm` is loaded, but no SUSFS function appears on the fault stack. The module's feature query establishes availability, not long-term stability, and does not establish it caused this panic.
- The SUSFS initialization log shows several optional syscall-table writes failed with `-14`; the module fell back or left those features off, yet reported loaded. Separately verify those features before relying on them. The bundled module SHA-256 `214599271eae4c6151ab13ddd4ea46b8608b1cb976082596e460e4676e09b728` matches the upstream 1.4.19 manifest, so the bundled NOTICE was corrected from 1.4.18 to 1.4.19.
- The device recovered without a manual reboot. Its `susfs_enabled` preference was set to `false`. Version 0.61.13 also changes the default to off. No further root or module-load attempt was made.

## Follow-up

Keep the holder out of the `adbd` service cgroup, or eliminate the need to retain unreaped stale-timer children. Validate the process/cgroup lifetime without triggering the timer UAF before another root test. Changing only the SUSFS loader cannot prevent this particular panic. Do not re-enable automatic SUSFS activation or publish a stability claim based on the current run.

## Holder cgroup fix

Version 0.61.14 moves a uid-0 holder with unreaped timer children from its service's `pid_<adbd>` cgroup into the existing `/system/uid_0` parent cgroup after the temporary pipe and SELinux state have been restored. It reads `/proc/self/cgroup` again and emits `HOLDER_CGROUP_DETACHED` only if the destination is exact. A failed move emits `KERNELSU_HOLDER_UNSAFE`, suppresses the native success marker, and leaves the process parked to avoid reaping the stale children. `runBzk6()` checks the cgroup layout before triggering the exploit and reports that unsafe result. A uid-0 holder on other exit paths also tries to detach before parking.

The bundled native binary built successfully, and its read-only `cgroupcheck` on the unrooted physical device found source `/system/uid_0/pid_9056` and target `/sys/fs/cgroup/system/uid_0/cgroup.procs` (owner `system:system`, mode `0775`). The debug APK installed without a reboot. **The move with live root and stale timer children has not yet been exercised on this boot.** A failure before uid 0 is obtained cannot be fully protected by this change, because the holder cannot yet write the target cgroup. Do not claim an end-to-end fix until the migrated holder survives an `adbd` restart in a bounded, explicitly monitored test.

The relevant AOSP behavior is documented in [`init/service.cpp`](https://android.googlesource.com/platform/system/core/+/master/init/service.cpp): `Service::KillProcessGroup` invokes `killProcessGroup` for `SIGKILL`. The POSIX CPU timer UAF and its timerqueue consequence are described in the [Android common kernel fix](https://android.googlesource.com/kernel/common/+/dc10911faab9da471b350c51e58898f94a3564e4). The bundled source provenance is recorded by [Root-My-Galaxy-Ultra 1.4.19's manifest](https://github.com/xorpix/Root-My-Galaxy-Ultra/blob/1.4.19/backends/susfs/build-manifest.json).
