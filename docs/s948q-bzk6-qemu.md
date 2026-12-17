# SM-S948Q / BZK6 QEMU check

On 2026-12-17, the exact `boot_a` partition was read from the test phone without
changing the device. Its SHA-256 was
`196a2317520fd2ae8a78f70032b69929945e5b56a27022165914d4c9f2ed4b59`,
matching the recorded factory boot image. The extracted ARM64 Image SHA-256 was
`92c0067f3452e6a5310c1039309af5c5514e0f6c6ba2c5215c8844f4a0659468`.

QEMU 11.1.4 was run with `virt`, `-cpu max`, four CPUs, 4 GiB RAM, the unchanged
Image, and a static BusyBox probe initramfs. The kernel printed its exact BZK6
version and then panicked at `back+0x0`, called by `rkp_robuffer_init`, on a
Samsung RKP `smc` instruction. This happened in `paging_init` before the
initramfs started. No TimerRoot code ran in this VM. The captured
[boot log](evidence/s948q-bzk6-qemu-boot.log) records the stop point.

This is a boot-environment limitation, not a failed exploit result. The
unmodified factory Image cannot reach the existing F7–F11 harness or the
S26 Ultra PTY workqueue path on QEMU `virt`. A QEMU-only vendor shim could be
investigated separately, but a run with such a shim would not reproduce the
phone's RKP, DEFEX, vendor `insmod`, SELinux policy, or KernelSU handoff. Keep
the S26 Ultra QEMU status **not tested** for the full root path.
