/*
 * LockScope Platform Implementation — Windows (Win32 / MSVC & MinGW).
 */

#include "platform.h"
#include "lockscope.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(CRITICAL_SECTION) <= sizeof(((ls_mutex_t *)0)->cs_buf),
               "ls_mutex_t.cs_buf too small for CRITICAL_SECTION");
#endif

/* ============================================================================
 * Clocks & Time
 * ============================================================================ */

static LARGE_INTEGER g_qpc_freq = { 0 };

uint64_t ls_mono_ns(void) {
    if (g_qpc_freq.QuadPart == 0) {
        QueryPerformanceFrequency(&g_qpc_freq);
    }
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    uint64_t freq = (uint64_t)g_qpc_freq.QuadPart;
    if (freq == 0) return 0;
    uint64_t sec = (uint64_t)now.QuadPart / freq;
    uint64_t rem = (uint64_t)now.QuadPart % freq;
    return sec * 1000000000ULL + (rem * 1000000000ULL) / freq;
}

/* Windows FILETIME epoch (1601-01-01) to Unix epoch (1970-01-01) in 100ns ticks */
#define LS_WIN_EPOCH_DIFF_100NS 116444736000000000ULL

uint64_t ls_real_ns(void) {
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    uint64_t ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    if (ticks < LS_WIN_EPOCH_DIFF_100NS) return 0;
    return (ticks - LS_WIN_EPOCH_DIFF_100NS) * 100ULL;
}

void ls_format_utc_stamp(char out[20]) {
    SYSTEMTIME st;
    GetSystemTime(&st);
    snprintf(out, 20, "%04u%02u%02uT%02u%02u%02uZ",
             (unsigned)(st.wYear % 10000u), (unsigned)(st.wMonth % 100u),
             (unsigned)(st.wDay % 100u), (unsigned)(st.wHour % 100u),
             (unsigned)(st.wMinute % 100u), (unsigned)(st.wSecond % 100u));
}

/* ============================================================================
 * Process & Thread Identity
 * ============================================================================ */

uint32_t ls_get_pid(void) {
    return (uint32_t)GetCurrentProcessId();
}

uint32_t ls_get_ppid(void) {
    DWORD pid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);
    uint32_t ppid = 0;
    if (Process32First(snap, &pe)) {
        do {
            if (pe.th32ProcessID == pid) {
                ppid = (uint32_t)pe.th32ParentProcessID;
                break;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return ppid;
}

uint32_t ls_get_tid(void) {
    return (uint32_t)GetCurrentThreadId();
}

void ls_reset_tid_cache(void) {
    /* No-op on Windows */
}

void ls_get_proc_identity(ls_proc_identity *out) {
    memset(out, 0, sizeof(*out));
    snprintf(out->os_name, sizeof(out->os_name), "windows");

    /* Derive stable boot_id from (GetSystemTimeAsFileTime - GetTickCount64) */
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t now_100ns = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    uint64_t up_100ns  = (uint64_t)GetTickCount64() * 10000ULL;
    uint64_t boot_sec  = (now_100ns > up_100ns) ? ((now_100ns - up_100ns) / 10000000ULL) : 0;
    snprintf(out->boot_id, sizeof(out->boot_id), "win-boot-%llu",
             (unsigned long long)boot_sec);

    FILETIME creation, exit_t, kernel_t, user_t;
    if (GetProcessTimes(GetCurrentProcess(), &creation, &exit_t, &kernel_t, &user_t)) {
        out->start_ticks = ((uint64_t)creation.dwHighDateTime << 32) |
                           (uint64_t)creation.dwLowDateTime;
    }

    snprintf(out->pidns, sizeof(out->pidns), "windows");

    DWORD n = GetModuleFileNameA(NULL, out->exe, (DWORD)sizeof(out->exe));
    if (n == 0 || n >= sizeof(out->exe)) {
        snprintf(out->exe, sizeof(out->exe), "unknown");
    }

    const char *sep1 = strrchr(out->exe, '\\');
    const char *sep2 = strrchr(out->exe, '/');
    const char *base = sep1 > sep2 ? sep1 : sep2;
    snprintf(out->argv0, sizeof(out->argv0), "%s", base ? base + 1 : out->exe);
}

/* ============================================================================
 * File Identity
 * ============================================================================ */

int ls_get_file_id(const char *path, ls_file_id *out) {
    memset(out, 0, sizeof(*out));
    if (!path || !path[0]) return -1;

    HANDLE h = CreateFileA(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;

    BY_HANDLE_FILE_INFORMATION info;
    BOOL ok = GetFileInformationByHandle(h, &info);
    CloseHandle(h);
    if (!ok) return -1;

    out->dev   = (uint64_t)info.dwVolumeSerialNumber;
    out->ino   = ((uint64_t)info.nFileIndexHigh << 32) | (uint64_t)info.nFileIndexLow;
    out->major = (uint32_t)((info.dwVolumeSerialNumber >> 16) & 0xFFFFu);
    out->minor = (uint32_t)(info.dwVolumeSerialNumber & 0xFFFFu);
    out->valid = 1;
    return 0;
}

/* ============================================================================
 * Ring Mapping
 * ============================================================================ */

int ls_ring_map_file(const char *path, size_t sz, ls_ring_map_t *out) {
    memset(out, 0, sizeof(*out));
    out->file_handle = INVALID_HANDLE_VALUE;
    if (!path || !path[0] || sz == 0) return -1;

    HANDLE hFile = CreateFileA(
        path,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (hFile == INVALID_HANDLE_VALUE) return -1;

    DWORD hi = (DWORD)(((uint64_t)sz) >> 32);
    DWORD lo = (DWORD)(((uint64_t)sz) & 0xFFFFFFFFu);
    HANDLE hMap = CreateFileMappingA(hFile, NULL, PAGE_READWRITE, hi, lo, NULL);
    if (!hMap) {
        CloseHandle(hFile);
        DeleteFileA(path);
        return -1;
    }

    void *addr = MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, sz);
    if (!addr) {
        CloseHandle(hMap);
        CloseHandle(hFile);
        DeleteFileA(path);
        return -1;
    }

    out->addr        = addr;
    out->size        = sz;
    out->is_file     = 1;
    out->file_handle = hFile;
    out->map_handle  = hMap;
    snprintf(out->path, sizeof(out->path), "%s", path);
    return 0;
}

int ls_ring_map_anon(size_t sz, ls_ring_map_t *out) {
    memset(out, 0, sizeof(*out));
    out->file_handle = INVALID_HANDLE_VALUE;
    if (sz == 0) return -1;

    DWORD hi = (DWORD)(((uint64_t)sz) >> 32);
    DWORD lo = (DWORD)(((uint64_t)sz) & 0xFFFFFFFFu);
    HANDLE hMap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, hi, lo, NULL);
    if (!hMap) return -1;

    void *addr = MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, sz);
    if (!addr) {
        CloseHandle(hMap);
        return -1;
    }

    out->addr       = addr;
    out->size       = sz;
    out->is_file    = 0;
    out->map_handle = hMap;
    return 0;
}

void ls_ring_unmap(ls_ring_map_t *m, int unlink_file) {
    if (!m) return;
    if (m->addr) {
        if (m->is_file) {
            FlushViewOfFile(m->addr, m->size);
        }
        UnmapViewOfFile(m->addr);
        m->addr = NULL;
    }
    if (m->map_handle) {
        CloseHandle((HANDLE)m->map_handle);
        m->map_handle = NULL;
    }
    if (m->file_handle && m->file_handle != INVALID_HANDLE_VALUE) {
        CloseHandle((HANDLE)m->file_handle);
        m->file_handle = INVALID_HANDLE_VALUE;
    }
    if (unlink_file && m->is_file && m->path[0]) {
        DeleteFileA(m->path);
    }
    m->size = 0;
    m->is_file = 0;
    m->path[0] = '\0';
}

/* ============================================================================
 * File I/O
 * ============================================================================ */

ls_fd_t ls_open_append(const char *path) {
    HANDLE h = CreateFileA(
        path,
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    return (h == INVALID_HANDLE_VALUE) ? LS_INVALID_FD : (ls_fd_t)h;
}

int ls_write_all(ls_fd_t fd, const void *buf, size_t len) {
    if (fd == LS_INVALID_FD) return -1;
    const char *p = (const char *)buf;
    size_t off = 0;
    while (off < len) {
        DWORD chunk = (len - off > 0x7FFFFFFFu) ? 0x7FFFFFFFu : (DWORD)(len - off);
        DWORD written = 0;
        if (!WriteFile((HANDLE)fd, p + off, chunk, &written, NULL) || written == 0) {
            return -1;
        }
        off += (size_t)written;
    }
    return 0;
}

int ls_fsync_fd(ls_fd_t fd) {
    if (fd == LS_INVALID_FD) return -1;
    return FlushFileBuffers((HANDLE)fd) ? 0 : -1;
}

void ls_close_fd(ls_fd_t fd) {
    if (fd != LS_INVALID_FD) {
        CloseHandle((HANDLE)fd);
    }
}

int ls_mkdir_p(const char *path) {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    while (len > 1 && (tmp[len - 1] == '/' || tmp[len - 1] == '\\')) {
        if (len == 3 && tmp[1] == ':') break;
        tmp[--len] = '\0';
    }
    char *start = tmp;
    if (len >= 2 && tmp[1] == ':') {
        start = tmp + 2;
    }
    if (*start == '/' || *start == '\\') start++;
    for (char *p = start; *p; p++) {
        if (*p == '/' || *p == '\\') {
            char saved = *p;
            *p = '\0';
            if (!CreateDirectoryA(tmp, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
                return -1;
            }
            *p = saved;
        }
    }
    if (!CreateDirectoryA(tmp, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        return -1;
    }
    return 0;
}

int ls_unlink_path(const char *path) {
    return DeleteFileA(path) ? 0 : -1;
}

/* ============================================================================
 * Threading, Synchronization & Process Hooks
 * ============================================================================ */

static void ensure_cs_init(ls_mutex_t *m) {
    if (InterlockedCompareExchange(&m->state, 0, 0) == 2) return;
    if (InterlockedCompareExchange(&m->state, 1, 0) == 0) {
        InitializeCriticalSection((CRITICAL_SECTION *)m->cs_buf);
        InterlockedExchange(&m->state, 2);
    } else {
        while (InterlockedCompareExchange(&m->state, 0, 0) != 2) {
            SwitchToThread();
        }
    }
}

int ls_mutex_init(ls_mutex_t *m) {
    memset(m, 0, sizeof(*m));
    InitializeCriticalSection((CRITICAL_SECTION *)m->cs_buf);
    m->state = 2;
    return 0;
}

void ls_mutex_destroy(ls_mutex_t *m) {
    if (m && m->state == 2) {
        DeleteCriticalSection((CRITICAL_SECTION *)m->cs_buf);
        m->state = 0;
    }
}

void ls_mutex_lock(ls_mutex_t *m) {
    ensure_cs_init(m);
    EnterCriticalSection((CRITICAL_SECTION *)m->cs_buf);
}

void ls_mutex_unlock(ls_mutex_t *m) {
    LeaveCriticalSection((CRITICAL_SECTION *)m->cs_buf);
}

typedef struct win_thread_trampoline {
    ls_thread_fn fn;
    void        *arg;
} win_thread_trampoline;

static DWORD WINAPI win_thread_entry(LPVOID param) {
    win_thread_trampoline *tr = (win_thread_trampoline *)param;
    ls_thread_fn fn = tr->fn;
    void *arg = tr->arg;
    free(tr);
    fn(arg);
    return 0;
}

int ls_thread_create(ls_thread_t *t, ls_thread_fn fn, void *arg) {
    win_thread_trampoline *tr = (win_thread_trampoline *)malloc(sizeof(*tr));
    if (!tr) return -1;
    tr->fn = fn;
    tr->arg = arg;
    HANDLE h = CreateThread(NULL, 0, win_thread_entry, tr, 0, NULL);
    if (!h) {
        free(tr);
        return -1;
    }
    t->handle = h;
    return 0;
}

int ls_thread_join(ls_thread_t t) {
    if (!t.handle) return -1;
    WaitForSingleObject((HANDLE)t.handle, INFINITE);
    CloseHandle((HANDLE)t.handle);
    return 0;
}

void ls_sleep_ms(uint32_t ms) {
    Sleep(ms);
}

void ls_atfork_register(void (*child_fn)(void)) {
    (void)child_fn; /* No fork() on Windows */
}

void ls_atexit_register(void (*fn)(void)) {
    atexit(fn);
}

#ifndef LOCKSCOPE_STATIC
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    /* Do not call lockscope_shutdown() inside DllMain: joining the flusher
     * thread under the Windows loader lock can deadlock FreeLibrary().
     * Clean shutdown is handled via atexit() outside the loader lock. */
    return TRUE;
}
#endif
