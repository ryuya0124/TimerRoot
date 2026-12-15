# SM-S948Q / BZK6 TimerRoot port

This is a Galaxy-specific development branch based on
[Chillet's Laboratory](https://github.com/MVN123123123123123/chillets-laboratory),
itself a TimerRoot fork. The existing arrows/M08 branch is left as Git history.
No TimerRoot trigger has been run on the S26 Ultra. The candidate profile stays
in `conf/unsupported/`, which the APK build excludes.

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
the SELinux cred blob offset `0x8`. The trace must confirm which
allocation call sites the live phone takes before a UAF attempt.

## Samsung backend

The branch retains the upstream diabl0w Samsung backend for its existing
profiles. On this exact `SM-S948Q` build, it stages the KernelSU-Next backend
copied from the user's DFRoot pinned backend, originating from
[Root My Galaxy Ultra 1.4.18](https://github.com/xorpix/Root-My-Galaxy-Ultra/releases/tag/1.4.18).
The copied asset SHA-256 is
`fa15ff4226cf972396810f7d2d949c817b9dc459e2cf12793cc7a161c0f58c59`.
The app requires the installed `com.rifsxd.ksunext` manager version code
33763 or 33764 (UAPI 7). This pairing matches the current phone but has not been exercised
through TimerRoot. The native code also permits that exact manager package
for Samsung profiles.

## Next gates

1. Read-only `target` and `selfcheck` on the phone with this exact profile.
2. Controlled trace of timer, task, and cred allocations to confirm return
   sites, allocation sizes, and SELinux blob placement.
3. Only then, with a fresh exclusive device window, one bounded exploit run
   and recovery plan. Keep auto-root disabled until multiple clean boots pass.

`tools/galaxy-profile` reproduces the Image/BTF/kallsyms call-order and layout
checks in Go. The raw firmware files and full symbol snapshot remain outside
the repository.
