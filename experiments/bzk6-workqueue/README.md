# BZK6 workqueue experiment

For a source-level comparison of DFRoot and Galaxy TimerRoot variants after
UID 0, see [POST_UID0_COMPARISON.md](POST_UID0_COMPARISON.md).

This is an isolated native experiment for `SM-S948Q` build
`S948QOPS1BZK6`. The old shared-worklist route remains blocked in the APK.
The PTY-owned work item route passed a UID 0 proof and loaded KernelSU-Next
on the physical phone. Its binary is built with
`TIMERROOT_UNSAFE_PTY_EXPERIMENT` and packaged only for this exact build.
The app must still pass an end-to-end test before release.
`umhread` changes its own kernel pipe pointer through the timer UAF, reads
the workqueue chain, then parks; it must be followed by a normal device
reboot. `umhproof` is a separate root proof path that does not load a
KernelSU backend. The historical `umhpipe-ksu` runs used `ksu-install.sh`;
the current candidate stages DFRoot's module and bootstrap through
`dfroot-handoff.sh`. Reboot normally between physical attempts because the
failed timer plant holds a zombie in a parked native process.

`timer.c` is adapted from the MIT-licensed
[SM-S936B CVE-2026-98260 implementation](https://github.com/k-o-n-t-o-r/sm-s936b-cve-2026-98260)
at the locally reviewed shallow clone. Its license is preserved in
`LICENSE.upstream`. The S25+ constants were replaced with values from the
exact BZK6 Image, BTF, and live traces. The successful physical run below
is specific to this build; it does not establish compatibility elsewhere.

On boot `25ef2655-4fcd-482d-b0d4-eeff0449b290`, `calibrate` captured 512
timers, page event IDs 334/332, the runtime text shift `-0x60000`, and direct
map base `0xffffff7f80000000`. A separate `pipeleak` trace captured the
runtime `alloc_pipe_info` return sites `0xffffffc080395b48` and
`0xffffffc080395bc0`, giving static sites `0xffffffc0803f5b48` and
`0xffffffc0803f5bc0`. The source's initially uninitialized `page_pair`
entries have been zero-initialized so the free event ID is reliable. Trace
settings were read back as `tracing_on=0`, buffer size `7`, and no triggers.

BTF places `workqueue_struct.dfl_pwq` at `0xc0`,
`pool_workqueue.nr_active` at `0x60`, `work_struct` at 32 bytes, and
`subprocess_info.complete` at `0x20`. The 6.12 workqueue completion path
uses `wq->node_nr_active` for unbound queues; the candidate gives the fake
pool workqueue a private bound-style workqueue on the same held page to avoid
decrementing the real queue's counter. Its behavior has only been inspected
in disassembly. The CFI word immediately before
`call_usermodehelper_exec_work` matches the worker's expected function type.

The physical Image discovery starts with the S26 Ultra placement reported in
[OEMpocalypse Part 2](https://calif.io/research/oempocalypse-part-2), then
checks each candidate against the exact Image header, kernel banner, and live
`kimage_vaddr`/`kimage_voffset`. The successful `umhread` boot located the
Image at `0xc7870000`; a later, separately booted device reports Kernel code
starting at `0xc7930000` in root-readable `/proc/iomem`. Physical placement
therefore changes across boots independently of the virtual text slide. The
candidate scans and validates the current boot rather than reusing either
observed address.

The first `umhread` run on a clean boot caused a kernel panic when its fake
pipe buffer was read. Last-kmsg shows `pipe_read` calling
`__arch_copy_to_user` with source `0xffffff592f548000`; the leaked marker
PFN was `0x9af548`, whose expected direct-map address is
`0xffffff892f548000`. The BZK6 Image's `copy_page_to_iter` computes the
source with `0x00ffffd000000000 + (struct_page << 6)` before tagging the top
byte. The difference traces to the inherited `VMEMMAP_BASE` constant. It
has been changed to `0xfffffffec0000000`, and the `mapcheck` mode verifies
the conversion without invoking the UAF. The corrected mapping passed on
the device. On the second run, the marker read succeeded and the diagnostic
found the live Image at `0xc7870000`, `events_unbound` workqueue
`0xffffff8001cf8e00`, pool workqueue `0xffffff8001972200`, and worker pool
`0xffffff8002479400`. It stopped at `UMH_DRY_READY`; no helper ran. The
device then normally rebooted and returned with SELinux Enforcing and UID
2000 for ADB shell.

Before permitting a proof run, static disassembly identified another fatal
path: `call_usermodehelper_exec_work` calls `kfree(info)` if its cleanup
callback is NULL. Our fake `subprocess_info` is in a user-backed page and
cannot be passed to `kfree`. The candidate now points cleanup to BZK6's
`umh_keys_cleanup`, which has the expected CFI type and calls
`key_put(info->data)`; `info->data` is explicitly NULL and BZK6's
`key_put(NULL)` returns immediately. This avoids the direct invalid free,
and was confirmed in the one-time `umhproof` run. The process produced a
root-owned proof containing `uid=0(root)` and `ROOT_SHELL_OK`, restored
SELinux Enforcing and its original pipe buffer, and then parked to hold one
failed-plant zombie until the normal reboot. This proves temporary UID 0
execution, not KernelSU installation.

The first official KernelSU stage returned 1 without a module. Toybox
`unshare -m` retained shared mount propagation, so the bind over
`/system/bin/logcat` was visible outside the child namespace; the normal
reboot restored the original Samsung file. The next stage used a native
helper to isolate mounts, but Samsung DEFEX killed that executable from
`/data/local/tmp` (`Safeplace violation`, exit 137). That run did not bind
over `logcat` and also ended with a normal reboot. The current stage uses
only Android's trusted `sh`, `unshare`, and `mount`, makes the child mount
tree recursively slave, and refuses to bind if shared mount propagation
remains. On its first run, all three bounded marker reclaim attempts failed
to establish the fake pipe buffer; the last attempt returned the pipe's
original one-byte `A` marker. The KSU script did not start. The candidate
now checks `FIONREAD` after each reclaim and retries only if the original
one-byte pipe state is intact. A fresh boot is required for another run.

The next run reached the isolated KSU loader without changing the global
`logcat` mount. DEFEX then denied its inherited `ksu-install.log` descriptor
(`Immutable root violation`). The script now sends the loader's standard
descriptors to `/dev/null` and closes its proof and sysctl descriptors in
the child. This correction awaits a run. A separate run passed the pipe
checks but found no Image within the original 32 candidate slots above
`0xc7800000`; it parked before any workqueue write. The Image locator now
scans all 64 KiB-aligned starts that fit the exact 44 MiB Image in the
observed `0xc7000000` to `0xcc000000` physical region. Every accepted
start still needs a matching live Image identity or the exact header and
build banner. The next attempt panicked before the wider scan began:
`pipe_read+0xb0` dereferenced a NULL `pipe_buffer.ops` at the old marker PFN.
The marker PFN had been verified earlier in the same run, but two reclaim
attempts and heavy spray allocation followed before the first user-backed
read. Page migration during that interval is a plausible cause, not yet
proven. The current kernel allows compaction of mlocked pages, so `mlock`
alone would not protect a physical PFN. The experiment now holds the marker
page through a separate unread `vmsplice` pipe and checks two changing
`pipe_buffer.len` values via `FIONREAD` before a read or write dereferences
its ops pointer. The nonexploit `pincheck` mode passed on the BZK6 phone:
`vmsplice`, `FIONREAD`, and a mutable page behaved as expected without a
reboot or SELinux change. The subsequent TimerRoot run passed the guarded
pipe reads and verified the current boot's physical Image before queuing its
UID 0 helper. The phone recovered after the earlier panic and the existing
DFRoot temporary root remained usable.

DFRoot's working handoff is not merely `uid=0` followed by `ksud`: its
temporary `dfroot-android16-6.12.ko` first patches the Samsung
`task_defex_enforce` and `task_defex_user_exec` checks (and SELinux as needed),
then starts its bootstrap and the pinned `ksud` with `--allow-shell --kmi
android16-6.12 --package-name me.weishu.kernelsu`. The TimerRoot branch uses
the same pinned daemon, KMI/package arguments, and staged environment.

The first guarded `umhpipe-ksu` run on a clean boot reached the root helper
(`uid=0`, `u:r:kernel:s0`) and the isolated bind. `ksud late-load` returned
1, with no DEFEX denial in the captured dmesg. After the helper wrote
`KSU_LATELOAD_RC=1`, the parent still waited for its 90-second success
timeout. At 26 seconds, it exited on a signal before restoring `pipe->bufs`;
last-kmsg records a fatal `free_pipe_info+0xbc` fault when the kernel tried to
free the user-backed fake pipe array. The parent now detects the failure
marker immediately, stops its helper loops after work consumption, and
ignores ADB/Shizuku hangup signals during the critical interval. A subsequent
failure run restored SELinux and the original pipe buffer without a panic.
The loader error identified a missing `/data/local/tmp/.ksud-stage`: DFRoot's
bootstrap copies the pinned daemon there before `late-load` renames it to
`/data/adb/ksud`. The script now stages and verifies that copy.

On clean boot `cc6ce35a-2986-427f-9fba-e029cd18e19d`, the next physical
run found the Image at `0xc7910000`, executed the helper as UID 0 in
`u:r:kernel:s0`, and loaded KernelSU. The staged loader matched the pinned
SHA-256 `ab76887f0e45cf68ed886897950493fad6a131693820eec55f6c58ebc355fe95`.
The loader consumed `/data/local/tmp/.ksud-stage` and created a different
`/data/adb/ksud` (SHA-256 `08f891d2a58e530458d9ee0554734a351449a9b9b5929fe30287fc728b133bc4`);
its exact packaging or rewrite is not yet established.
ADB `su -c id` returned `uid=0(root) ... context=u:r:ksu:s0` on the same
boot, with SELinux Enforcing and the global Samsung `/system/bin/logcat` still
at its original 186928 bytes. TimerRoot restored the temporary SELinux byte
and original pipe buffer, then parked to hold failed-plant zombies until a
normal reboot. Do not terminate that parked process in this boot.

The loader was captured through command substitution for this diagnostic
run. Its daemon inherited the substitution pipe, so the shell waited even
after KernelSU became available. The parent logged `KERNELSU_MISSING` when
the proof marker was not written; that message did not reflect the live
KernelSU state. The local script now redirects loader output to `/dev/null`
instead of capturing it, and the parent distinguishes a live control channel
with a missing proof marker. The revised script and workqueue binary were
packaged into the app for one physical KernelSU-Next run.

On boot `f1dbb03f-0a55-4460-ba39-5a552e325a37`, the app selected
KernelSU-Next, staged its pinned daemon and ran `umhpipe-ksu`. The UI briefly
reported KernelSU active, then the phone panicked and rebooted. The next
boot's last-kmsg records `list_del corruption` in `work_grab_pending` during
`ufshcd_suspend_clkscaling`, with `prev=0xffffff8002479428`: the same worker
pool list head TimerRoot modified. The UFS item expected its own list entry
but found the empty head. This is consistent with another producer adding
work concurrently with TimerRoot's unlocked insertion or the worker's
consumption of the fake item. The trace proves worklist corruption; it does
not establish the exact interleaving. KernelSU-Next itself loaded, and the
panic stack does not name its code or SusFS. The preserved app log stops at
`umh worklist insertion verified` and has no `KERNELSU_PROOF_VALIDATED`
marker. The service waits for that marker before returning success, and SusFS
activation follows the service result. The record therefore does not show
that SusFS ran before the panic. The unsafe worklist insertion must be
redesigned before another run. Beta 2 blocks the path in the UI, preflight,
and shell service.
`logf` now flushes stdio before `fsync` so future diagnostic lines reach disk.

## Native `request_module` alternative check (2026-12-16)

The phone was first updated from beta 1 to beta 2. DFRoot supplied temporary
root solely for a bounded kernel-behavior probe; TimerRoot's UAF was not run.
The boot ID stayed `e8e2517e-be35-49c3-b57d-60076441fee6`, and SELinux
remained Enforcing. `/proc/sys/kernel/modprobe` was initially empty. A root
probe temporarily set it to either a harmless script under `/data/local/tmp`
or `/system/bin/true`, invoked unsupported socket families and protocols, and
restored the empty value with a shell trap and a four-second fallback timer.

An isolated tracefs instance recorded nine calls into `__request_module`.
With the temporary path configured, `security_kernel_module_request`
returned zero, and each call reached `call_usermodehelper_setup` and
`call_usermodehelper_exec` (which returned zero). There was no
`call_usermodehelper_exec_work` or `kernel_execve` event, and the harmless
script's marker was not created. The trace instance and its kprobes were
removed after each probe.

Disassembly of the exact BZK6 Image explains the result:
`call_usermodehelper_setup` stores a compile-time pointer into
`subprocess_info.path` rather than the caller's path. The pointer addresses a
single NUL byte in Image rodata at offset `0x19446ed`. This matches the
Android common kernel's
[`CONFIG_STATIC_USERMODEHELPER_PATH`](https://android.googlesource.com/kernel/common/+/d7df784e03c6bdd392ef317822de597f3cce350d/kernel/umh.c)
behavior when
configured as an empty string. `call_usermodehelper_exec` checks the first
byte and returns zero without queuing work when it is empty. Thus changing
`modprobe_path` cannot trigger the legitimate workqueue on this build. The
route remains rejected; no live kernel code or rodata was patched.

## Static helper string alternative: rejected (2026-12-16)

A separate, research-only candidate attempted to avoid touching
`worker_pool.worklist`. The exact BZK6 boot Image showed that
`call_usermodehelper_setup` points at the empty static helper string at Image
offset `0x19446ed`. The candidate would temporarily replace that string
with `/tmp/x`, trigger a normal `request_module` call, and restore the bytes
after a UID-0 proof. It did **not** modify the installed app or enable its
BZK6 run gate.

One physical attempt on boot `33745577-228f-4396-b827-90d5a391ec1f`
reached the arbitrary kernel read/write primitive and logged a successful
SELinux state write. The next seven-byte write to the static helper string
caused a fatal permission fault. The following boot's `last_kmsg` identifies
PID 31737 (`timerroot-bzk6-`), a kernel write to read-only direct-map address
`ffffff80491946ed`, `__arch_copy_from_user` from `pipe_write`, and
`Kernel panic - not syncing: Oops: Fatal exception`. No helper proof or
KernelSU load was recorded. The phone returned on boot
`629bc5c9-34aa-401a-ab16-077a06c43082` with SELinux Enforcing; DFRoot was
started afterward for log recovery. The alternative was removed from the
source, and the app's BZK6 gate remains closed. Retrying the same rodata
write would reproduce the fault.

## PTY-owned work item: read-only preflight (2026-12-16)

The exact BZK6 BTF places `tty_port.buf` at `+0`, its `work` at `+0x8`,
`sentinel` at `+0x60`, and `tail` at `+0x90`. Recovered Image symbols place
`flush_to_ldisc` at static `0xffffffc08037f384`, with this image's
`+0x160000` virtual load offset already accounted for. Android's 6.12
[`pty_common_install`](https://android.googlesource.com/kernel/common/+/refs/heads/android16-6.12/drivers/tty/pty.c)
allocates two `tty_port` objects, first the slave's; its master write calls
`tty_insert_flip_string_and_push_buffer` on that slave. The latter uses
[`queue_work(system_unbound_wq, &buf->work)`](https://android.googlesource.com/kernel/common/+/refs/heads/android16-6.12/drivers/tty/tty_buffer.c).
`tty_buffer_init` initializes this work item only when creating the port.

With DFRoot already active, `pty-layout-probe.c` used ordinary PTY creation
and one-byte write, with no TimerRoot UAF or kernel write. The raw trace
recorded two `0x1b0` allocations at runtime sites
`0xffffffc080d07754` and `0xffffffc080d07770` on boot
`629bc5c9-34aa-401a-ab16-077a06c43082`, followed by queueing work at
`first_port+0x8` (`0xffffff883287e408`) with function
`0xffffffc08036f384` (`flush_to_ldisc`). The trace event identifies
`events_unbound`. The trace state and event filters were restored to off
and `none`; the boot ID did not change.

`umhptyread` is an **isolated, unsafe-macro-only** native preflight. It
creates and primes its own PTY, traces both port allocations, enters the
existing TimerRoot pipe-read path, then checks the slave port's head, tail,
work-list links, and original function. It parks for a normal reboot without
changing the work callback. The packaged app still blocks BZK6. The read preflight ran while the
user's DFRoot temporary root was active. On the same boot it reached
`PTY_READ_READY`: the slave port was `0xffffff88ea9f0000`, head and tail
both pointed to `0xffffff889ecd4000` rather than the sentinel, the work
entry was self-linked, and the original callback matched the Image-derived
`0xffffffc08036f384`. The complete log was saved as
`/tmp/timerroot-bzk6-pty-read-run1.log` on the Mac before the required
normal reboot. This validated the read-only preflight on BZK6. The
overlapping `tty_bufhead.lock`, `priority`, and `sentinel.next` fields require
a quiet work item and a recoverable original snapshot. The work must
complete before restoring those bytes or closing either PTY descriptor.

The isolated `umhptyproof` then ran **once** on a clean boot,
`cfcd9490-fd4a-4d7a-bd40-f1a0c6f779db`, with ADB UID 2000 and no `su`
available beforehand. It leaked and primed its own slave port, checked the
head/tail and idle work entry, saved the 72 overlapping bytes, and changed
only that PTY's callback and adjacent state. A one-byte master write queued
the work through the kernel's normal API. The helper created a root-owned
proof with `uid=0(root)` and `u:r:kernel:s0`; the native log printed
`ROOT_PROOF_VALIDATED`. It then restored the saved PTY bytes, the original
SELinux state, and the pipe backing. The same boot ID remained, system_server
and SystemUI were running, and `getenforce` reported `Enforcing`. The full
log was saved as `/tmp/timerroot-bzk6-pty-proof-run1.log` on the Mac. A
normal reboot was requested to clear the held timer zombie and trace
triggers. This establishes a working UID-0 handoff for this build in one
physical run; it does not yet establish repeat stability or a working
KernelSU handoff from the PTY route.

The first `umhptyksu` run on clean boot
`ea8d5e86-fe86-4077-8834-30cc922f6805` reached the same PTY work and
kernel-context UID 0 helper, then stopped in the handoff script before
module loading. The script tried to read DFRoot's private preference XML
with `sed`, which Samsung's policy denied (`Operation not permitted`) even
for this UID 0 helper. It wrote `KSU_LATELOAD_RC=1`; the native parent logged
`KERNELSU_MISSING` after restoring the PTY, SELinux, and pipe. `su` remained
unavailable and the boot ID did not change. The script now delays private
preference and daemon-hash checks until after the DFRoot module reports a
successful bootstrap. This ordering fix has not yet been tested. The
captured logs are `/tmp/timerroot-bzk6-pty-ksu-run1.log` and
`/tmp/timer-dfroot-handoff-run1.log` on the Mac.

The second `umhptyksu` run on boot
`a0cb256b-7ca8-49a5-8527-109b37560839` reached the module-launch child.
The child created an isolated bind mount over a vendor library, but
`/proc/self/attr/exec` refused a transition to `u:r:vendor_modprobe:s0`
(`Operation not permitted`) from the helper's kernel domain. No DFRoot
module or KernelSU started. The script timed out on its `/dev/dfm6` marker,
reported failure, and TimerRoot restored the PTY bytes, SELinux Enforcing,
and the pipe backing. The boot ID remained unchanged.
The logs were saved as `/tmp/timerroot-bzk6-pty-ksu-run2.log` and
`/tmp/timer-dfroot-handoff-run2.log`; a normal reboot was requested for the
held timer zombie. The next candidate retains the isolated vendor bind but
executes the trusted vendor `insmod` without requesting that forbidden
context transition. This has not been tested.

The third run on boot `976d19e2-7ed5-414a-9c07-fbcf4b442e13` again
reached UID 0 and queued the PTY work, but did not reach `insmod`. A comment
inside the outer single-quoted `sh -c` program contained an apostrophe
(`module's`), ending that quote in the parent shell. The resulting argument
split explains the otherwise nonsensical `mount: 'marker'->'is'` log and the
missing module-launch marker. The native parent timed out, restored the PTY,
SELinux, and pipe, and logged `KERNELSU_MISSING`; no `/dev/df*` marker or
`su` appeared. The nested `sh -c` string was replaced with a separate
`--load-module` branch in the same script so comments cannot alter the
argument boundaries; `bash -n` alone had not caught this error. This run
did **not** test whether the unchanged-context
`insmod` path is permitted. Logs were saved as
`/tmp/timerroot-bzk6-pty-ksu-run3.log` and
`/tmp/timer-dfroot-handoff-run3.log` on the Mac.

## DFRoot handoff audit

The historical TimerRoot `ksu-install.sh` is not DFRoot's post-execution chain.
It stages a daemon and invokes `late-load` directly through an isolated bind
mount. DFRoot's `exp.c` instead arranges for init to execute
`/vendor/bin/insmod` on its KMI-matched module. `lkm/dfroot.c` patches the
Samsung DEFEX checks and, when needed, SELinux checks; it then creates a
usermode helper, explicitly replaces the empty static helper path with
`/system/bin/sh`, and launches DFRoot's bootstrap. The bootstrap adopts the
zygote environment, sets selected block devices read-only, optionally adds
ordinary `disable` markers to modules, copies the selected daemon to
`/data/local/tmp/.ksud-stage`, then calls `late-load` with the selected
manager. Its `ksud start: SUCCESS` marker is the final result.

Running just DFRoot's bootstrap from TimerRoot's UID 0 shell would still skip
the module's Samsung policy changes. A faithful handoff must include the
module loading stage and the bootstrap, with matching manager selection and
staged assets. That downstream correction alone cannot remove TimerRoot's
preceding unlocked worklist insertion race. Keep the BZK6 app gate closed
until the kernel handoff mechanism itself is redesigned and physically
validated.

The new, untested candidate packages the exact `android16-6.12` DFRoot module
and calls the installed DFRoot 4.7-galaxy.3 bootstrap after the UID 0 handoff.
It checks the module hash and requires TimerRoot and DFRoot to select the same
manager. It uses a private bind mount over a vendor library for `insmod` and
does not write a partition. The module's corresponding source and GPL-2.0
license are in this directory; they were copied from DFRoot commit
`3a26b2f6325bef263bf7f3cb3816d9c56853543f`. The app gate remains
closed because the worklist insertion can still corrupt unrelated work.

## Worklist-free setuid candidate: inconclusive (2026-12-16)

On the physical BZK6 boot, `/tmp` is a shell-writable, executable tmpfs mount
without `nosuid`; the shell has `NoNewPrivs: 0`. The exact BTF places
`task_struct.files` at `+0x940`, `files_struct.fdt` at `+0x20`,
`fdtable.fd` at `+0x8`, `file.f_inode` at `+0x28`, and `inode.i_mode` and
`inode.i_uid` at `+0x0` and `+0x4`. In principle, the existing arbitrary
kernel read/write primitive could locate an open `/tmp` file's inode and make
it root-owned and setuid without touching a shared workqueue. This is an
unimplemented candidate, not a proven root path.

For a bounded behavior check while DFRoot temporary root was already active,
a 6,448-byte diagnostic executable was placed on `/tmp`, owned by UID 0, and
given mode `4755`. The ADB command stopped responding when it executed the
file; no UID/EUID result was returned. The phone rebooted. On the next boot
(`/proc/sys/kernel/random/boot_id` =
`b4765f73-a085-4346-889f-6f16520ca2d0`), `/tmp` was empty, KernelSU root
was available through TailADB, and SELinux remained Enforcing. The previous
boot's `last_kmsg` records `InitFatalReboot: signal 4` followed by
`Attempted to kill init!`; it does not identify the diagnostic executable as
the cause. Later offline analysis found a more specific clue: the crashing
`init` PC was `0x113b8c` in BZK6's `libc++.so` (matching Build ID
`3c55e736843ec0ef5373038263fc7da706a01eba`). DFRoot chooses the
executable segment's tail at `0x113aa8` for its temporary hook payload; PC
minus that address is `0xe4`, exactly the payload's `openat` syscall
instruction in the locally assembled `libcxx.S`. The original file bytes at
the corresponding offset `0x10fb8c` are zero. DFRoot had loaded its module
about 1.4 seconds earlier. These facts place the crash PC inside DFRoot's
temporary hook region; they do not show which bytes were mapped there when
the signal occurred, whether DFRoot cleanup had begun, or whether this
experiment contributed to the reboot. The user's repeated ordinary DFRoot
runs have been stable. Do not attribute this single reboot to DFRoot or the
setuid check without additional evidence. The setuid check yielded no
UID/EUID result and must not be called a success.

The shell's `CapBnd` was `00000000008000c0`, which excludes `CAP_SYS_MODULE`
(bit 16). Even a successful setuid transition would therefore not by itself
grant the module-loading capability DFRoot's handoff needs. In contrast,
`init` has `CapBnd=000001ffffffffff` on this phone. DFRoot patches a library
that `init` executes, forks from `init`, and loads the module in that child.
The resulting module creates a kernel usermode helper and overrides the empty
static-helper path before queueing it. TimerRoot's shell-inherited capability
ceiling and direct worklist insertion are different problems. No further phone
mutation was performed after the reboot; this candidate stays disabled.

## PTY-owned handoff: KernelSU-Next loaded (2026-12-16)

The PTY-owned work item proof reached UID 0 on a clean BZK6 boot, restored
the original PTY bytes, SELinux state, and redirected pipe backing, and
parked with the failed timer zombie held. The separate KernelSU run used
`dfroot-handoff.sh` to load the installed DFRoot module through a private
vendor bind mount. On boot `eb8c8bba-77eb-4100-b800-e65be5216ec4`,
`su -c id` returned UID 0 in `u:r:ksu:s0`, while SELinux was Enforcing.
The DFRoot daemon hash matched the reviewed KernelSU-Next daemon and
`/proc/modules` showed the late-loaded module. This is a TimerRoot-origin
load; DFRoot's own exploit was not invoked on that boot.

The module's `insmod` reports `No such device` after its successful
initialization because its init function returns `-ENODEV`. The launch
script did not write its final proof file, so the earlier native parent
waited the full 90 seconds and printed `KERNELSU_MISSING` despite the live
driver. Its cleanup still completed. The PTY route now accepts a validated
KernelSU control response after helper completion, labels that outcome
`KERNELSU_CONTROL_VALIDATED`, and records the script proof separately.
The app compares the live control version with the selected manager after
native cleanup. Its own `su` grant is reported separately.
An app-driven clean-boot run was then used to check packaging and UI together.
The host copies of this run's logs are `/tmp/timerroot-bzk6-pty-ksu-run4.log`
and `/tmp/timer-dfroot-handoff-run4.log`.

The first app-driven run on clean boot
`2c5e4df3-e8b5-41cb-be0e-9f99d6dfa689` used the packaged PTY binary
and reached `KERNELSU_CONTROL_VALIDATED` without rebooting. `su -c id`
returned UID 0 in `u:r:ksu:s0`; the selected Next manager and DFRoot daemon
hash matched, and SELinux remained Enforcing. The native process then exited
normally, but the Java caller required its own `su` grant and immediately
classified the exited process as failure. The first app-run logs are
`/tmp/timerroot-bzk6-app-run1.log` and
`/tmp/timerroot-bzk6-app-handoff-run1.log`.

A second app run on clean boot
`313d7b0c-5957-461b-8037-0093385ced31` again reached
`KERNELSU_CONTROL_VALIDATED`; ADB `su -c id` returned UID 0 and SELinux
remained Enforcing. Waiting longer did not make the app's own `su` check pass:
KernelSU treats the Shizuku-launched TimerRoot service as this app, which
does not yet have a Superuser grant. The app now uses a read-only KernelSU
control probe with a byte marker that prevents older binaries from executing
an unknown argument, and compares the live driver version with the selected
manager. It reports driver activation independently of this app's own grant.
Root-dependent app actions stay gated until that grant exists. Reopening the
updated app on the second run displayed KernelSU active and corrected the
same-boot false failure history to success without another exploit attempt.

The final app build was tested on a third clean boot,
`f6c356ed-f537-4a49-8591-b59a259a18b3`. Before the run, the read-only
`ksucontrol` mode reported no driver, and `su` was unavailable. The app's
one-time run reached `KERNELSU_CONTROL_VALIDATED`; ADB `su -c id` returned
UID 0 in `u:r:ksu:s0`, SELinux was Enforcing, and the app recorded
`galaxy_run_state=SUCCEEDED` without a Superuser grant for itself. The UI
showed KernelSU active and a separate permission-needed note. The boot ID
did not change during the run. This verifies the initial-use result path
for the exact BZK6 build and the selected KernelSU-Next backend.

## Bundled bootstrap (2026-12-20)

The current app no longer requires an installed DFRoot app. It bundles the
DFRoot-derived module source and binary, a bootstrap built from DFRoot's
source with TimerRoot's device-protected data path, and pinned KernelSU
daemons for each selectable manager. The app stages the bootstrap, daemon,
and manager preference before the native attempt. The module launches the
TimerRoot-owned bootstrap. The repository's `LICENSE.dfroot` retains the
upstream credit and license for the copied code.

With DFRoot disabled for user 0, the first physical attempt rebooted during
the UAF plant before reaching the backend handoff. After the reboot, the
second attempt loaded KernelSU-Next UAPI 7, returned UID 0 through `su`, and
kept SELinux Enforcing. The device matrix and limitations are recorded in
`../../docs/PHONE-TEST-2026-12-20.md`.
