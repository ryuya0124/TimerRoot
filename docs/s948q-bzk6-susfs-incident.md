# SM-S948Q / BZK6: SUSFS automatic activation test

2026-12-20, Galaxy S26 Ultra, `S948QOPS1BZK6`, KernelSU-Next UAPI 7. This note records the observed behavior; it does not identify a kernel faulting instruction.

## Activation

- Before the fix, the Shizuku user service reported `su is not available (is KernelSU loaded?)` for SUSFS status, while ADB `su -c id` returned uid 0 in `u:r:ksu:s0`. KernelSU profiles for `com.kpgc.timerroot` and `com.android.shell` both had `allow_su: true`.
- The user service had a separate mount namespace from the app/ADB shell. Moving the SUSFS status and loader calls to the app process made the existing grant usable.
- At 04:46:25, the app log reported `SusFS active: v2.4.0 (GKI-LKM)`. Read-only `ksud susfs version`, `variant`, and `features` returned `v2.4.0`, `GKI-LKM`, and the required features. The loader was invoked only once. The boot ID was `ddec94aa-061c-42be-8888-1e48db48b682`.

## Unexpected restart

- Around 04:48:49, ADB and LAN connectivity dropped. The next boot ID was `1b8bdef6-6008-484a-93e9-886e217d7f01`; temporary root was gone. Samsung DropBox recorded `SYSTEM_LAST_KMSG_45_20261220_044849_KP`.
- The readable DropBox entry contained bootloader output and no kernel stack trace. `logcat -L` was unavailable and `/sys/fs/pstore` was denied to shell. This evidence links the restart in time to SUSFS activation, but does not prove that the module caused it.
- The device recovered without a manual reboot. Its `susfs_enabled` preference was set to `false`. Version 0.61.13 also changes the default to off. No further root or module-load attempt was made.

## Follow-up

Obtain the actual fault trace before re-enabling automatic activation for this device. A successful feature query proves that the module loaded; it does not establish stability after loading.
