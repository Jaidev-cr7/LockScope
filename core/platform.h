#ifndef LOCKSCOPE_PLATFORM_H
#define LOCKSCOPE_PLATFORM_H

/*
 * LockScope Cross-Platform OS Abstraction Layer (Linux, macOS, Windows).
 * All OS-specific headers and syscalls live in platform_{linux,macos,windows}.c.
 */

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef LS_EXPORT
#  if defined(_WIN32) || defined(__CYGWIN__)
#    ifdef LOCKSCOPE_STATIC
#      define LS_EXPORT
#    else
#      define LS_EXPORT __declspec(dllexport)
#    endif
#  elif defined(__GNUC__) || defined(__clang__)
#    define LS_EXPORT __attribute__((visibility("default")))
#  else
#    define LS_EXPORT
#  endif
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifdef _WIN32
#define LS_PATH_SEP         '\\'
#define LS_DEFAULT_BASE_VFS "win32"
#else
#define LS_PATH_SEP         '/'
#define LS_DEFAULT_BASE_VFS "unix"
#endif

#if defined(_MSC_VER)
#define LS_THREAD_LOCAL __declspec(thread)
#else
#define LS_THREAD_LOCAL __thread
#endif

#if defined(__GNUC__) || defined(__clang__)
#define LS_LIKELY(x)   __builtin_expect(!!(x), 1)
#define LS_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define LS_LIKELY(x)   (x)
#define LS_UNLIKELY(x) (x)
#endif

/* ============================================================================
 * Clocks & Time
 * ============================================================================ */

uint64_t ls_mono_ns(void);
uint64_t ls_real_ns(void);
void     ls_format_utc_stamp(char out[20]);

/* ============================================================================
 * Process & Thread Identity
 * ============================================================================ */

uint32_t ls_get_pid(void);
uint32_t ls_get_ppid(void);
uint32_t ls_get_tid(void);
void     ls_reset_tid_cache(void);

typedef struct ls_proc_identity {
    char     boot_id[128];
    uint64_t start_ticks;
    char     pidns[128];
    char     exe[512];
    char     argv0[256];
    char     os_name[16]; /* "linux", "macos", "windows" */
} ls_proc_identity;

void ls_get_proc_identity(ls_proc_identity *out);

/* ============================================================================
 * File Identity (cross-platform device + inode / volume + file index)
 * ============================================================================ */

typedef struct ls_file_id {
    uint64_t dev;
    uint64_t ino;
    uint32_t major;
    uint32_t minor;
    int      valid;
} ls_file_id;

int ls_get_file_id(const char *path, ls_file_id *out);

/* ============================================================================
 * File-Backed & Anonymous Ring Memory Mapping
 * ============================================================================ */

typedef struct ls_ring_map_t {
    void  *addr;
    size_t size;
    int    is_file;
#ifdef _WIN32
    void  *file_handle;
    void  *map_handle;
#else
    int    fd;
#endif
    char   path[PATH_MAX];
} ls_ring_map_t;

int  ls_ring_map_file(const char *path, size_t sz, ls_ring_map_t *out);
int  ls_ring_map_anon(size_t sz, ls_ring_map_t *out);
void ls_ring_unmap(ls_ring_map_t *m, int unlink_file);

/* ============================================================================
 * File I/O
 * ============================================================================ */

#ifdef _WIN32
typedef void *ls_fd_t;
#define LS_INVALID_FD ((ls_fd_t)(intptr_t)-1)
#else
typedef int ls_fd_t;
#define LS_INVALID_FD (-1)
#endif

ls_fd_t ls_open_append(const char *path);
int     ls_write_all(ls_fd_t fd, const void *buf, size_t len);
int     ls_fsync_fd(ls_fd_t fd);
void    ls_close_fd(ls_fd_t fd);
int     ls_mkdir_p(const char *path);
int     ls_unlink_path(const char *path);

/* ============================================================================
 * Threading, Synchronization & Process Hooks
 * ============================================================================ */

#ifdef _WIN32
typedef struct ls_mutex_t {
    volatile long state; /* 0 = uninit, 1 = initing, 2 = ready */
    void         *cs_buf[8]; /* opaque CRITICAL_SECTION storage */
} ls_mutex_t;
#define LS_MUTEX_INITIALIZER { 0, { 0 } }

typedef struct ls_thread_t {
    void *handle;
} ls_thread_t;
#else
#include <pthread.h>
typedef pthread_mutex_t ls_mutex_t;
#define LS_MUTEX_INITIALIZER PTHREAD_MUTEX_INITIALIZER

typedef pthread_t ls_thread_t;
#endif

typedef void *(*ls_thread_fn)(void *arg);

int  ls_mutex_init(ls_mutex_t *m);
void ls_mutex_destroy(ls_mutex_t *m);
void ls_mutex_lock(ls_mutex_t *m);
void ls_mutex_unlock(ls_mutex_t *m);

int  ls_thread_create(ls_thread_t *t, ls_thread_fn fn, void *arg);
int  ls_thread_join(ls_thread_t t);
void ls_sleep_ms(uint32_t ms);

void ls_atfork_register(void (*child_fn)(void));
void ls_atexit_register(void (*fn)(void));

#endif /* LOCKSCOPE_PLATFORM_H */
