# Galaxy TimerRoot manager matrix (2026-12-20)

Device: SM-S948Q, S948QOPS1BZK6, Android 17. Each trial began after a full
reboot with no KernelSU driver loaded. Shizuku ran as shell through wireless
debugging. No firmware or boot partition was written.

| Selected manager | Boot ID | Live driver | Result |
| --- | --- | --- | --- |
| KernelSU-Next UAPI 7 | `666d586e-7803-482b-ad93-d1fbe485ae11` | 33763 / UAPI 7 | UID 0, selected manager Working, SELinux Enforcing |
| Spoofed KernelSU-Next UAPI 5 | `0e03e416-ec16-49e2-b8bf-19d5d25854d8` | 33390 / UAPI 5 | UID 0, selected manager Working, SELinux Enforcing |
| KernelSU | `e68dfae8-5489-402d-82a8-022863eb6255` | 32769 / UAPI 7 | UID 0, selected manager Working, SELinux Enforcing |

The first UAPI 7 attempt stopped before module loading: the UID-0 Samsung
helper could not read DFRoot's private bootstrap before the policy module
started. The bootstrap-content check now runs after module initialization.
The next UAPI 7 attempt loaded a stale KernelSU daemon left by DFRoot; the
TimerRoot choice and live driver disagreed. Version 0.61.8 added a
signature-protected DFRoot staging request before the native attempt. The
remaining three trials used that staging request and loaded the selected
driver. The driver and manager preference were checked after each run.

The UAPI 5 trial loaded the correct driver, but Samsung denied an optional
write to `/data/local/tmp/root-proof.txt` after module initialization. The
native parent validated the live KernelSU control API and the app reported
active root. Version 0.61.9 removed the success-path proof write. The
KernelSU trial also loaded the correct driver; version 0.61.9 initially
classified its driver version 32769 as a mismatch. Version 0.61.10 accepts
32769. The final 0.61.10 APK was rerun from clean boots for UAPI 5
(`e66c2d1d-1e0f-4b14-bbc2-776e8a33461b`) and KernelSU
(`e95b3334-b801-4b6f-a267-c9bf7d973089`). Both returned a success
message in the app, UID 0, and SELinux Enforcing. The UAPI 5 helper can
still log a proof-file write denial when it misses the transient DFRoot
marker; the native control check and root result remain successful.

Screen rotation previously recreated MainActivity, clearing transient
progress and visible log state. The activity now handles rotation and screen
size changes without recreation. On-device, the process ID remained 20765
through a portrait-to-landscape-to-auto rotation check. A rotation during a
native exploit was not performed.

After testing, both apps were reset to standard Next UAPI 7. A final full
reboot cleared TimerRoot's held timer state; DFRoot 4.7-fork.10 then loaded
Next driver 33763 on boot `402065f6-21d3-412b-a6a6-1c1197f7e88a`.
The phone was left with UID 0 and SELinux Enforcing. TimerRoot's own
Superuser check still reports that permission is needed for SUSFS actions;
this is separate from the verified KernelSU load and shell UID 0.

Version 0.61.11 moved the bootstrap and pinned daemons into TimerRoot's own
device-protected storage. With DFRoot disabled for user 0, the first
TimerRoot attempt caused a kernel reboot during the second UAF plant, before
the module handoff. After the reboot, a second attempt on boot
`ddec94aa-061c-42be-8888-1e48db48b682` completed: live driver 33763 / UAPI 7,
`su -c id` returned UID 0, SELinux stayed Enforcing, and the TimerRoot home
screen reported KernelSU running. DFRoot was then re-enabled and its updated
APK installed. The first attempt's reboot demonstrates that this route is
still not deterministic; the independent backend handoff succeeded on the
second attempt. UAPI 5 and KernelSU standalone variants were verified in the
earlier matrix only while DFRoot provided the bootstrap, so their new bundled
backend path remains unverified on the device.

Version 0.61.12 restores an explicit BZK6 module-disable choice. On the
running phone, the new Recovery switch wrote `disable_modules=true` to
TimerRoot's own device-protected preferences. Pressing Prepare preserved
that value. The switch was then turned off and the preference read back as
false. No modules were disabled and no additional exploit or reboot ran.
