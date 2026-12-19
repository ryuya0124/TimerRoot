#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/wait.h>
#include <sys/utsname.h>
#include <unistd.h>

#define BLKROSET   0x125d
#define KSUD_STAGE "/data/user_de/0/com.kpgc.timerroot/ksud"
#define PINNED_BACKEND "/data/user_de/0/com.kpgc.timerroot/pinned_backend"
#define KSUD       "/data/adb/ksud"
#define KSUD_RELOAD_STAGE "/data/local/tmp/.ksud-stage"
#define PREFS_PATH "/data/user_de/0/com.kpgc.timerroot/shared_prefs/timerroot.xml"
#define MODULES_DIR "/data/adb/modules"

static int pref_true(const char *buf, const char *key)
{
    char needle[64];
    snprintf(needle, sizeof(needle), "name=\"%s\"", key);
    char *p = strstr(buf, needle);
    if (!p) return 0;
    char *tag_end = strchr(p, '>');
    char *v = strstr(p, "value=\"true\"");
    return v && tag_end && v < tag_end;
}

static int read_prefs(char *su_manager, size_t su_manager_size, int *soft_reboot,
                      int *disable_modules)
{
    int fd = open(PREFS_PATH, O_RDONLY);
    if (fd < 0) return -1;

    char buf[4096];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';

    char *p = strstr(buf, "name=\"su_manager\">");
    if (!p) return -1;
    p += strlen("name=\"su_manager\">");
    char *end = strchr(p, '<');
    if (!end) return -1;
    size_t len = end - p;
    if (len == 0 || len >= su_manager_size) return -1;
    memcpy(su_manager, p, len);
    su_manager[len] = '\0';

    *soft_reboot = pref_true(buf, "soft_reboot");
    *disable_modules = pref_true(buf, "disable_modules");

    return 0;
}

static int adopt_zygote_env(void)
{
    FILE *f = popen("pidof zygote64 zygote", "r");
    if (!f) return -1;
    int pid = 0;
    fscanf(f, "%d", &pid);
    pclose(f);
    if (!pid) return -1;

    char path[32];
    snprintf(path, sizeof(path), "/proc/%d/environ", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    static char buf[16384];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    for (char *p = buf, *end = buf + n; p < end; p += strlen(p) + 1)
        putenv(p);
    return 0;
}

static int should_ro(const char *name)
{
    size_t len = strlen(name);
    if (!strcmp(name, "super"))  return 1;
    if (!strcmp(name, "misc"))   return 1;
    if (!strcmp(name, "steady")) return 1;
    if (len >= 2 && name[len - 2] == '_' &&
        (name[len - 1] == 'a' || name[len - 1] == 'b'))
        return 1;
    return 0;
}

static int set_partitions_ro(void)
{
    DIR *dir = opendir("/dev/block/by-name");
    if (!dir)
        return -1;

    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (!should_ro(ent->d_name))
            continue;

        char path[128];
        snprintf(path, sizeof(path), "/dev/block/by-name/%s", ent->d_name);

        int fd = open(path, O_RDONLY);
        if (fd < 0)
            continue;

        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISBLK(st.st_mode)) {
            int on = 1;
            ioctl(fd, BLKROSET, &on);
        }
        close(fd);
    }

    closedir(dir);
    return 0;
}

static int late_load_running(void)
{
    DIR *d = opendir("/proc");
    if (!d)
        return 0;
    struct dirent *e;
    char path[64], buf[256];
    int found = 0;
    while ((e = readdir(d)) != NULL) {
        char *end;
        strtol(e->d_name, &end, 10);
        if (*end) continue;
        snprintf(path, sizeof(path), "/proc/%s/cmdline", e->d_name);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        int n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        for (int i = 0; i < n; i++)
            if (!buf[i]) buf[i] = ' ';
        if (strstr(buf, "ksud") && strstr(buf, "late-load")) {
            found = 1;
            break;
        }
    }
    closedir(d);
    return found;
}

static int run_ctx(const char *ctx, char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        if (ctx) {
            int fd = open("/proc/self/attr/exec", O_WRONLY);
            if (fd >= 0) { write(fd, ctx, strlen(ctx)); close(fd); }
        }
        execv(argv[0], argv);
        _exit(127);
    }
    int status;
    if (waitpid(pid, &status, 0) != pid) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* The pinned Galaxy daemons copy this file before installing the driver. */
static int stage_reload_daemon(void)
{
    int src = open(KSUD_STAGE, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (src < 0) return -1;
    int dst = open(KSUD_RELOAD_STAGE,
                   O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0700);
    if (dst < 0) { close(src); return -1; }
    char buf[65536];
    ssize_t n;
    int failed = 0;
    while ((n = read(src, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t written = write(dst, buf + off, (size_t)(n - off));
            if (written <= 0) { failed = 1; break; }
            off += written;
        }
        if (failed) break;
    }
    if (n < 0 || fchmod(dst, 0700) || fsync(dst)) failed = 1;
    close(dst);
    close(src);
    return failed ? -1 : 0;
}

static void touch(const char *path)
{
    int fd = open(path, O_CREAT | O_WRONLY, 0666);
    if (fd >= 0)
        close(fd);
}

/* The next unrooted boot computes security.sehash from the stock SELinux
 * file_contexts. Never seed that cache after a module has mounted a different
 * context file. This runs before ksud late-load and therefore before KSU's
 * module mounts. A mount or module we cannot account for makes us skip it. */
static int stock_file_contexts_visible(void)
{
    FILE *f = fopen("/proc/modules", "r");
    if (!f) return 0;
    char line[4096];
    int safe = 1;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "kernelsu ", 9) ||
            !strncmp(line, "susfs", 5)) {
            safe = 0;
            break;
        }
    }
    if (ferror(f)) safe = 0;
    fclose(f);
    if (!safe) return 0;

    f = fopen("/proc/self/mountinfo", "r");
    if (!f) return 0;
    static const char *const context_dirs[] = {
        "/system/etc/selinux", "/system_ext/etc/selinux",
        "/product/etc/selinux", "/vendor/etc/selinux",
        "/odm/etc/selinux"
    };
    while (fgets(line, sizeof(line), f)) {
        char *save = NULL;
        char *field = strtok_r(line, " ", &save);
        for (int i = 1; field && i < 5; i++)
            field = strtok_r(NULL, " ", &save);
        if (!field) { safe = 0; break; }
        for (size_t i = 0; i < sizeof(context_dirs)/sizeof(context_dirs[0]); i++) {
            size_t n = strlen(context_dirs[i]);
            if (!strncmp(field, context_dirs[i], n) &&
                (field[n] == '\0' || field[n] == '/')) safe = 0;
        }
        if (strstr(save ? save : "", " - overlay ")) safe = 0;
        if (!safe) break;
    }
    if (ferror(f)) safe = 0;
    fclose(f);
    return safe;
}

/* Android's restorecon compares sehash before traversing the subtree. Do not
 * keep an app-side success marker: setxattr errors can leave a stale digest. */
static int cache_media_contexts(void)
{
    struct stat st;
    if (lstat("/data/media", &st) || !S_ISDIR(st.st_mode) ||
        !stock_file_contexts_visible()) return -1;
    char *argv[] = { "/system/bin/restorecon", "-R", "/data/media", NULL };
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        execv(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    for (int tick = 0; ; tick++) {
        pid_t done = waitpid(pid, &status, WNOHANG);
        if (done == pid) break;
        if (done < 0) return -1;
        if (tick == 5) touch("/dev/dfm7");
        usleep(100000);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status)) return -1;
    /* restorecon can return success even when a sehash setxattr failed. */
    unsigned char digest[20];
    if (getxattr("/data/media", "security.sehash", digest,
                 sizeof(digest)) != sizeof(digest)) return -1;
    return 0;
}

/* Mark every installed module disabled before ksud runs. A broken module
 * otherwise loads on the next boot and bootloops the device. */
static int disable_modules(void)
{
    DIR *dir = opendir(MODULES_DIR);
    if (!dir) return -1;

    struct dirent *ent;
    int failed = 0;
    while ((ent = readdir(dir))) {
        if (ent->d_name[0] == '.')
            continue;
        char module[512], path[544];
        if (snprintf(module, sizeof(module), MODULES_DIR "/%s", ent->d_name)
                >= (int)sizeof(module) ||
            snprintf(path, sizeof(path), "%s/disable", module) >= (int)sizeof(path)) {
            failed = 1;
            continue;
        }
        struct stat st;
        if (lstat(module, &st) || !S_ISDIR(st.st_mode)) continue;
        if (lstat(path, &st) == 0) {
            if (!S_ISREG(st.st_mode)) failed = 1;
            continue;
        }
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (fd < 0) failed = 1;
        else close(fd);
    }
    closedir(dir);
    return failed ? -1 : 0;
}

int main(void)
{
    touch("/dev/dfm1");
    char su_manager[256];
    int soft_reboot, disable_mods;
    if (read_prefs(su_manager, sizeof(su_manager), &soft_reboot, &disable_mods) != 0) {
        touch("/dev/dfme0");
        return 1;
    }

    touch("/dev/dfm2");
    if (adopt_zygote_env())
        touch("/dev/dfmw0");

    touch("/dev/dfm3");
    if (set_partitions_ro())
        touch("/dev/dfmw1");

    if (disable_mods) {
        touch("/dev/dfm4");
        if (disable_modules()) {
            touch("/dev/dfme1");
            return 1;
        }
    }

    if (stage_reload_daemon()) {
        touch("/dev/dfme2");
        return 1;
    }
    int media_cache = cache_media_contexts();
    if (media_cache == 0) touch("/dev/dfm8");
    else touch("/dev/dfmw2");
    int pinned_backend = access(PINNED_BACKEND, F_OK) == 0;
    touch("/dev/dfm5");
    char *argv_galaxy[] = { KSUD_STAGE, "late-load", "--allow-shell", "--kmi",
                            "android16-6.12", "--package-name", su_manager, NULL };
    char *argv_other[] = { KSUD_STAGE, "late-load", "--package-name", su_manager, NULL };
    if (run_ctx(NULL, pinned_backend ? argv_galaxy : argv_other) == 0) {
        touch("/dev/dfm6");
        if (soft_reboot) {
            while (late_load_running()) sleep(1);
            run_ctx("u:r:ksu:s0", (char *[]){ KSUD, "soft-reboot", NULL });
        }
    } else {
        touch("/dev/dfme2");
        return 1;
    }

    return 0;
}
