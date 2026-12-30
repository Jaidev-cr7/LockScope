/*
 * LockScope Platform Implementation — Linux.
 */

#include "platform.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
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
        t = (uint32_t)syscall(SYS_gettid);
        tls_tid = t;
    }
    return t;
}

void ls_reset_tid_cache(void) {
    tls_tid = 0;
}

static void read_file_trimmed(const char *path, char *buf, size_t cap) {
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0) {
        buf[0] = '\0';
        return;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) {
        buf[--n] = '\0';
    }
}

static uint64_t read_self_start_ticks(void) {
    char buf[1024];
    read_file_trimmed("/proc/self/stat", buf, sizeof(buf));
    char *rparen = strrchr(buf, ')');
    if (!rparen) return 0;
    /* Field 2 ends at ')'. Field 3 starts after ") ". Field 22 is the 20th field after ')'. */
    char *p = rparen + 1;
    int field = 2;
    while (*p) {
        while (*p == ' ') p++;
        if (!*p) break;
        field++;
        if (field == 22) {
            return strtoull(p, NULL, 10);
        }
        while (*p && *p != ' ') p++;
    }
    return 0;
}

static void read_self_argv0(char *buf, size_t cap) {
    buf[0] = '\0';
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0) {
        buf[0] = '\0';
        return;
    }
    buf[n] = '\0';
    /* cmdline is NUL-separated; buf now holds argv[0]. */
}

void ls_get_proc_identity(ls_proc_identity *out) {
    memset(out, 0, sizeof(*out));
    snprintf(out->os_name, sizeof(out->os_name), "linux");

    read_file_trimmed("/proc/sys/kernel/random/boot_id", out->boot_id, sizeof(out->boot_id));
    if (!out->boot_id[0]) {
        snprintf(out->boot_id, sizeof(out->boot_id), "unknown-boot");
    }

    out->start_ticks = read_self_start_ticks();

    ssize_t nlink = readlink("/proc/self/ns/pid", out->pidns, sizeof(out->pidns) - 1);
    if (nlink > 0) {
        out->pidns[nlink] = '\0';
    } else {
        snprintf(out->pidns, sizeof(out->pidns), "unknown");
    }

    nlink = readlink("/proc/self/exe", out->exe, sizeof(out->exe) - 1);
    if (nlink > 0) {
        out->exe[nlink] = '\0';
    } else {
        snprintf(out->exe, sizeof(out->exe), "unknown");
    }

    read_self_argv0(out->argv0, sizeof(out->argv0));
    if (!out->argv0[0]) {
        snprintf(out->argv0, sizeof(out->argv0), "unknown");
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
    out->major = major(st.st_dev);
    out->minor = minor(st.st_dev);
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
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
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
    clock_nanosleep(CLOCK_MONOTONIC, 0, &req, NULL);
}

void ls_atfork_register(void (*child_fn)(void)) {
    pthread_atfork(NULL, NULL, child_fn);
}

void ls_atexit_register(void (*fn)(void)) {
    atexit(fn);
}
