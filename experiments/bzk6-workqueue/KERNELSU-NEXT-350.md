# Galaxy KernelSU-Next 3.5.0 backend

The `kernelsu-next-350.ksud` daemon and matching `kernelsu-next-350-manager.ko`
were built from [KernelSU-Next v3.5.0](https://github.com/KernelSU-Next/KernelSU-Next/releases/tag/v3.5.0),
commit `11c5ff88ed5da6dde1ffef055335352a37c36ae6`. Apply
`next-350-samsung.patch` to that tag before building. The patch adapts the
[Root My Galaxy Ultra Samsung compatibility patch](https://github.com/xorpix/Root-My-Galaxy-Ultra/blob/1.5.7/backends/kernelsu-next/samsung-compat-33769.patch)
for the 3.5.0 source, adds the selected manager package parameter, and
preserves the late-load daemon staging order. It applies cleanly to the tag.

Build the LKM with `ghcr.io/ylarod/ddk-min:android16-6.12-20260828`,
`CONFIG_KSU=m`, `CONFIG_KSU_SAMSUNG_KDP=y`,
`CONFIG_KSU_SAMSUNG_RKP=y`, `CONFIG_KSU_SAMSUNG_DEFEX=y`, and
`CONFIG_DEBUG_INFO_BTF_MODULES=`. Strip it with `llvm-strip -d`, copy it to
`userspace/ksud/bin/aarch64/android16-6.12_kernelsu.ko`, then build the
Android daemon with Rust 1.101.0 and NDK 29.0.13113456.

| File | SHA-256 |
| --- | --- |
| `kernelsu-next-350-manager.ko` | `7c718ff750d7e3b840bef8006fc3e991cc4fa0bcaab0196077e6ea4b6728a443` |
| `kernelsu-next-350.ksud` | `fda7aeee8b3247140191538c35105dea1a151ed232ffd11ede8f03899eae5a78` |
| `next-350-samsung.patch` | `2aaacf29af581947cc76452aa14436bcc06d34d53341158416090e9ecfe39ecb` |

The APK packages one copy of the daemon at
`assets/samsung/libksud-next-350.so`. The bundled SusFS remains for the
official KernelSU backend. Only Next managers from 3.5.0 onward (code 33808+)
are selectable and use this pinned 33808
backend; future compatibility is unverified. With this backend, install the separate
[`susfs4ksu-for-lkm` v2.4.0-r9 module](https://github.com/inforcqb/susfs4ksu-for-lkm/releases/tag/v2.4.0-r9)
in the manager and fully reboot. This backend has build verification; a
physical root-load test on SM-S948Q/BZK6 succeeded on 2027-01-02 with the
spoofed manager (33808), UID 0, UAPI 7 and SELinux Enforcing. The first
successful load was reported as a failure by the app because the PTY holder
could not leave its ADB service cgroup after KernelSU loaded. TimerRoot
0.61.19 checks the live KernelSU control interface before classifying that
result. A fresh run on the same firmware then recorded `SUCCEEDED` and kept
the existing module enablement state. Later manager releases remain untested.
