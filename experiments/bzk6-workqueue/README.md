# BZK6 workqueue experiment

This is an isolated, unfinished native candidate for `SM-S948Q` build
`S948QOPS1BZK6`. It is **not** an APK asset and the installed app cannot
execute it. The `umhpipe` and `umhpipe-ksu` modes return 78 before the UAF.
`umhread` is a diagnostic that changes its own kernel pipe pointer through
the timer UAF, reads the workqueue chain, then parks; it must be followed by
a normal device reboot. It does not launch a root helper.

`timer.c` is adapted from the MIT-licensed
[SM-S936B CVE-2026-98260 implementation](https://github.com/k-o-n-t-o-r/sm-s936b-cve-2026-98260)
at the locally reviewed shallow clone. Its license is preserved in
`LICENSE.upstream`. The S25+ constants are being replaced with values from
the exact BZK6 Image, BTF, and harmless live traces. This is not a claim of
exploit compatibility.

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
`kimage_vaddr`/`kimage_voffset`. This physical base has **not** yet been
verified on the Japanese BZK6 device. The marker-page-to-`struct page`
conversion and full workqueue path also await a dedicated device run.
