# SM-S948Q / BZK6: external SuSFS 2.4.0-r9 investigation

Status as of 2027-01-02. This is a diagnosis record, not a successful load claim.

## Observed on the phone

- The running kernel is `6.12.69-android16-6-p342046c-abogkiS948QOPS1BZK6-4k`. KernelSU is loaded, while `susfs_guard_lkm` and `/proc/susfs_*` are absent in the current boot.
- DFRoot 4.7-fork.14 and Galaxy TimerRoot 0.61.21 are already installed. Each installed base APK is byte-for-byte identical to its published release APK (SHA-256 `487130419c8591efbaf7e342e0bc55411745e96916f0014cad9dc18fe08ddfdb` and `467da724a140682c14d4a6aeecc63b55c5a7b8896ce4b1f09dc9d44d1a52669e`, respectively). The installed standard KernelSU-Next manager is v3.5.0 / 33808; the official KernelSU manager is v3.3.2 / 32767.
- The earlier r9 load attempt was reported as KallRecon `NO_LAYOUT`, followed by `init_module` errno 61. This happens in `ksu_init_symbol_resolver()` before the SuSFS hooks are installed; it does not show that the hooks themselves worked or failed. The old bundled RMGU SuSFS module loaded on the same build on 2026-12-14 and reported v2.4.0, but that result does not validate external r9 or long-term stability.
- The current TailADB session refuses privileged file reads with `this Tailscale host is not allowed to elevate`. Its unprivileged logcat has no retained r9 load record. The exact current module ZIP/hash, `load.log`, and kernel diagnostic remain unconfirmed until local ADB can read them.

## Upstream comparison

- [v2.4.0-r9](https://github.com/inforcqb/susfs4ksu-for-lkm/releases/tag/v2.4.0-r9) is the newest 2.4.0 pre-release currently listed. It includes the first 2 MB tail fix from [issue #257](https://github.com/inforcqb/susfs4ksu-for-lkm/issues/257), but [issue #294](https://github.com/inforcqb/susfs4ksu-for-lkm/issues/294) documents a different `NO_LAYOUT` / errno 61 case still present in r9 on a 6.18 kernel. The Galaxy log is insufficient to identify its KallRecon layout or establish that #294 is the same defect.
- Samsung-specific RKP/KDP work is still in open upstream PRs: [credential helpers #298](https://github.com/inforcqb/susfs4ksu-for-lkm/pull/298), [RKP-aware text patching #302](https://github.com/inforcqb/susfs4ksu-for-lkm/pull/302), and [RKP LSM kprobe carrier #303](https://github.com/inforcqb/susfs4ksu-for-lkm/pull/303). These address later Samsung compatibility; they do not explain the earlier KallRecon discovery error by themselves.

## Next read-only checks

With local ADB authorized for root, capture the installed module's `module.prop`, `load.log`, selected `android16-6.12` `.ko` SHA-256, recent `dmesg` lines for `kallrecon` and `symbol_resolver`, and the current boot ID. Compare the installed binary with the r9 release asset before considering any patched build. Do not infer a fix from an `errno 61` match alone; `NO_LAYOUT` has multiple possible causes.

The previous TimerRoot holder panic is documented separately in [the December incident record](s948q-bzk6-susfs-incident.md). It must not be attributed to the external r9 module without new evidence.
