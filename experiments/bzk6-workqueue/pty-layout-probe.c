/* Diagnostic only: trace allocations made while opening one PTY. */
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define T "/sys/kernel/tracing/"

static int read_text(const char *path, char *dst, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n;
    if (fd < 0)
        return -1;
    n = read(fd, dst, cap - 1);
    close(fd);
    if (n < 0)
        return -1;
    dst[n] = 0;
    return 0;
}

static int write_text(const char *path, const char *value)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    size_t n = strlen(value);
    int ok;
    if (fd < 0)
        return -1;
    ok = write(fd, value, n) == (ssize_t)n;
    close(fd);
    return ok ? 0 : -1;
}

int main(void)
{
    const char *enable = T "events/kmem/kmalloc/enable";
    const char *filter = T "events/kmem/kmalloc/filter";
    const char *wq_enable = T "events/workqueue/workqueue_queue_work/enable";
    const char *wq_filter = T "events/workqueue/workqueue_queue_work/filter";
    const char *tracing = T "tracing_on";
    char old_enable[32], old_filter[512], old_tracing[32];
    char old_wq_enable[32], old_wq_filter[512];
    char wq_id_text[32];
    unsigned long wq_id;
    char pid_filter[64], line[4096];
    unsigned char raw[1 << 20];
    size_t used = 0;
    int master = -1, result = 1, configured = 0;
    FILE *trace;
    cpu_set_t cpu;

    if (read_text(enable, old_enable, sizeof(old_enable)) ||
        read_text(filter, old_filter, sizeof(old_filter)) ||
        read_text(wq_enable, old_wq_enable, sizeof(old_wq_enable)) ||
        read_text(wq_filter, old_wq_filter, sizeof(old_wq_filter)) ||
        read_text(T "events/workqueue/workqueue_queue_work/id",
                  wq_id_text, sizeof(wq_id_text)) ||
        read_text(tracing, old_tracing, sizeof(old_tracing))) {
        perror("save trace settings");
        return 1;
    }
    wq_id = strtoul(wq_id_text, NULL, 10);
    if (wq_id == 0 || wq_id > 65535) {
        fprintf(stderr, "invalid workqueue event ID\n");
        return 2;
    }
    if (old_tracing[0] != '0' || old_enable[0] != '0' ||
        old_wq_enable[0] != '0') {
        fprintf(stderr, "trace already active; refusing to replace it\n");
        return 2;
    }
    CPU_ZERO(&cpu);
    CPU_SET(0, &cpu);
    if (sched_setaffinity(0, sizeof(cpu), &cpu)) {
        perror("pin cpu 0");
        return 2;
    }
    snprintf(pid_filter, sizeof(pid_filter), "common_pid == %ld", (long)getpid());
    if (write_text(filter, pid_filter) || write_text(wq_filter, pid_filter) ||
        write_text(enable, "1") || write_text(wq_enable, "1")) {
        perror("configure trace");
        goto restore;
    }
    configured = 1;
    if (write_text(T "trace", "\n") || write_text(tracing, "1")) {
        perror("start trace");
        goto restore;
    }
    master = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (master < 0) {
        perror("open ptmx");
        goto restore;
    }
    printf("master_write=%zd\n", write(master, "A", 1));
    usleep(10000);
    if (write_text(tracing, "0")) {
        perror("stop trace");
        goto restore;
    }
    trace = fopen(T "trace", "r");
    if (!trace) {
        perror("read trace");
        goto restore;
    }
    printf("pid=%ld master_fd=%d\n", (long)getpid(), master);
    while (fgets(line, sizeof(line), trace)) {
        if (strstr(line, "bytes_req=432") || strstr(line, "bytes_req=760") ||
            strstr(line, "workqueue_queue_work:"))
            fputs(line, stdout);
    }
    fclose(trace);
    {
        int fd = open(T "per_cpu/cpu0/trace_pipe_raw", O_RDONLY | O_NONBLOCK);
        if (fd >= 0) {
            while (used < sizeof(raw)) {
                ssize_t n = read(fd, raw + used, sizeof(raw) - used);
                if (n <= 0)
                    break;
                used += (size_t)n;
            }
            close(fd);
        }
    }
    printf("raw_bytes=%zu\n", used);
    for (size_t i = 8; i + 40 <= used; i += 4) {
        uint32_t pid;
        uint64_t site, ptr, req, alloc;
        memcpy(&pid, raw + i - 4, 4);
        if (pid != (uint32_t)getpid())
            continue;
        memcpy(&site, raw + i, 8);
        memcpy(&ptr, raw + i + 8, 8);
        memcpy(&req, raw + i + 16, 8);
        memcpy(&alloc, raw + i + 24, 8);
        if ((req == 432 && alloc == 512) || (req == 760 && alloc == 1024))
            printf("raw site=%#llx ptr=%#llx req=%llu alloc=%llu\n",
                   (unsigned long long)site, (unsigned long long)ptr,
                   (unsigned long long)req, (unsigned long long)alloc);
    }
    for (size_t i = 8; i + 16 <= used; i += 4) {
        uint16_t type;
        uint32_t pid;
        uint64_t work, function;
        memcpy(&type, raw + i - 8, 2);
        memcpy(&pid, raw + i - 4, 4);
        if (type != wq_id || pid != (uint32_t)getpid())
            continue;
        memcpy(&work, raw + i, 8);
        memcpy(&function, raw + i + 8, 8);
        printf("queued work=%#llx function=%#llx\n",
               (unsigned long long)work, (unsigned long long)function);
    }
    result = 0;

restore:
    write_text(tracing, "0");
    if (configured)
        write_text(enable, "0");
    write_text(wq_enable, "0");
    write_text(filter, !strncmp(old_filter, "none", 4) ? "0" : old_filter);
    write_text(wq_filter,
               !strncmp(old_wq_filter, "none", 4) ? "0" : old_wq_filter);
    write_text(enable, old_enable);
    write_text(wq_enable, old_wq_enable);
    write_text(tracing, old_tracing);
    if (master >= 0)
        close(master);
    return result;
}
