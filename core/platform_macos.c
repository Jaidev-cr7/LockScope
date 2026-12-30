/*
 * LockScope Platform Implementation — macOS (Darwin).
 */

#include "platform.h"

#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* ============================================================================
 * Clocks & Time
 * ============================================================================ */

uint64_t ls_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

uint64_t ls_real_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

void ls_format_utc_stamp(char out[20]) {
    time_t now_t = time(NULL);
    struct tm gmt;
    gmtime_r(&now_t, &gmt);
    if (strftime(out, 20, "%Y%m%dT%H%M%SZ", &gmt) == 0) {
        snprintf(out, 20, "19700101T000000Z");
    }
}

/* ============================================================================
 * Process & Thread Identity
 * ============================================================================ */

static LS_THREAD_LOCAL uint32_t tls_tid = 0;

uint32_t ls_get_pid(void) {
    return (uint32_t)getpid();
}

uint32_t ls_get_ppid(void) {
    return (uint32_t)getppid();
}

uint32_t ls_get_tid(void) {
    uint32_t t = tls_tid;
    if (LS_UNLIKELY(t == 0)) {
        uint64_t tid64 = 0;
        pthread_threadid_np(NULL, &tid64);
        t = (uint32_t)(tid64 & 0xFFFFFFFFu);
        if (t == 0) t = 1;
        tls_tid = t;
    }
    return t;
}

void ls_reset_tid_cache(void) {
    tls_tid = 0;
}

void ls_get_proc_identity(ls_proc_identity *out) {
    memset(out, 0, sizeof(*out));
    snprintf(out->os_name, sizeof(out->os_name), "macos");

    /* Stable boot_id derived from sysctl KERN_BOOTTIME */
    struct timeval boottime;
    size_t bt_len = sizeof(boottime);
    int mib[2] = { CTL_KERN, KERN_BOOTTIME };
    if (sysctl(mib, 2, &boottime, &bt_len, NULL, 0) == 0 && boottime.tv_sec != 0) {
        snprintf(out->boot_id, sizeof(out->boot_id), "macos-boot-%lld.%06d",
                 (long long)boottime.tv_sec, (int)boottime.tv_usec);
    } else {
        snprintf(out->boot_id, sizeof(out->boot_id), "unknown-boot");
    }

    /* Process start timestamp in microseconds via proc_pidinfo */
    struct proc_bsdinfo bsd;
    memset(&bsd, 0, sizeof(bsd));
    if (proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, &bsd, (int)sizeof(bsd)) > 0) {
        out->start_ticks = (uint64_t)bsd.pbi_start_tvsec * 1000000ULL +
                           (uint64_t)bsd.pbi_start_tvusec;
    }

    snprintf(out->pidns, sizeof(out->pidns), "host");

    uint32_t exe_sz = (uint32_t)sizeof(out->exe);
    if (_NSGetExecutablePath(out->exe, &exe_sz) != 0 || !out->exe[0]) {
        snprintf(out->exe, sizeof(out->exe), "unknown");
    }

    const char *prog = getprogname();
    if (prog && prog[0]) {
        snprintf(out->argv0, sizeof(out->argv0), "%s", prog);
    } else {
        const char *slash = strrchr(out->exe, '/');
        snprintf(out->argv0, sizeof(out->argv0), "%s", slash ? slash + 1 : out->exe);
    }
}

/* ============================================================================
 * File Identity
 * ============================================================================ */

int ls_get_file_id(const char *path, ls_file_id *out) {
    memset(out, 0, sizeof(*out));
    if (!path || !path[0]) return -1;

    struct stat st;
    if (stat(path, &st) != 0) {
        return -1;
    }
    out->dev   = (uint64_t)st.st_dev;
    out->ino   = (uint64_t)st.st_ino;
    out->major = (uint32_t)major(st.st_dev);
    out->minor = (uint32_t)minor(st.st_dev);
    out->valid = 1;
    return 0;
}

/* ============================================================================
 * Ring Mapping
 * ============================================================================ */

int ls_ring_map_file(const char *path, size_t sz, ls_ring_map_t *out) {
    memset(out, 0, sizeof(*out));
    out->fd = -1;
    if (!path || !path[0] || sz == 0) return -1;

    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;

    void *mem = MAP_FAILED;
    if (ftruncate(fd, (off_t)sz) == 0) {
        mem = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    }
    if (mem == MAP_FAILED) {
        close(fd);
        unlink(path);
        return -1;
    }

    out->addr    = mem;
    out->size    = sz;
    out->is_file = 1;
    out->fd      = fd;
    snprintf(out->path, sizeof(out->path), "%s", path);
    return 0;
}

int ls_ring_map_anon(size_t sz, ls_ring_map_t *out) {
    memset(out, 0, sizeof(*out));
    out->fd = -1;
    if (sz == 0) return -1;

    void *mem = mmap(NULL, sz, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANON, -1, 0);
    if (mem == MAP_FAILED) return -1;

    out->addr    = mem;
    out->size    = sz;
    out->is_file = 0;
    return 0;
}

void ls_ring_unmap(ls_ring_map_t *m, int unlink_file) {
    if (!m) return;
    if (m->addr && m->size > 0) {
        munmap(m->addr, m->size);
    }
    if (m->fd >= 0) {
        close(m->fd);
        m->fd = -1;
    }
    if (unlink_file && m->is_file && m->path[0]) {
        unlink(m->path);
    }
    m->addr = NULL;
    m->size = 0;
    m->is_file = 0;
    m->path[0] = '\0';
}

/* ============================================================================
 * File I/O
 * ============================================================================ */

ls_fd_t ls_open_append(const char *path) {
    return open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
}

int ls_write_all(ls_fd_t fd, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

int ls_fsync_fd(ls_fd_t fd) {
    return fsync(fd);
}

void ls_close_fd(ls_fd_t fd) {
    if (fd >= 0) close(fd);
}

int ls_mkdir_p(const char *path) {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return -1;
    return 0;
}

int ls_unlink_path(const char *path) {
    return unlink(path);
}

/* ============================================================================
 * Threading, Synchronization & Process Hooks
 * ============================================================================ */

int ls_mutex_init(ls_mutex_t *m) {
    return pthread_mutex_init(m, NULL);
}

void ls_mutex_destroy(ls_mutex_t *m) {
    pthread_mutex_destroy(m);
}

void ls_mutex_lock(ls_mutex_t *m) {
    pthread_mutex_lock(m);
}

void ls_mutex_unlock(ls_mutex_t *m) {
    pthread_mutex_unlock(m);
}

int ls_thread_create(ls_thread_t *t, ls_thread_fn fn, void *arg) {
    return pthread_create(t, NULL, fn, arg);
}

int ls_thread_join(ls_thread_t t) {
    return pthread_join(t, NULL);
}

void ls_sleep_ms(uint32_t ms) {
    struct timespec req;
    req.tv_sec = ms / 1000u;
    req.tv_nsec = (long)(ms % 1000u) * 1000000L;
    nanosleep(&req, NULL);
}

void ls_atfork_register(void (*child_fn)(void)) {
    pthread_atfork(NULL, NULL, child_fn);
}

void ls_atexit_register(void (*fn)(void)) {
    atexit(fn);
}
