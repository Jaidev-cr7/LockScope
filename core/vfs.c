/*
 * LockScope SQLite VFS Wrapper (T1-01).
 * Full 16-method sqlite3_vfs v1..v3 pass-through wrapper with db/file identity
 * tracking and timing instrumentation on xOpen, xDelete, and xSleep.
 */

#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static sqlite3_vfs  g_ls_vfs;
static sqlite3_vfs *g_base_vfs = NULL;
static int          g_vfs_registered = 0;
static pthread_mutex_t g_vfs_mu = PTHREAD_MUTEX_INITIALIZER;

/* Monotonic process-local file_no counter */
static _Atomic uint32_t g_next_file_no = 1;

uint32_t ls_next_file_no(void) {
    return atomic_fetch_add_explicit(&g_next_file_no, 1, memory_order_relaxed);
}

/* ============================================================================
 * Process-local DB registry keyed by (st_dev, st_ino)
 * ============================================================================ */

#define LS_MAX_DBS 256

static pthread_mutex_t g_db_mu = PTHREAD_MUTEX_INITIALIZER;
static ls_db           g_dbs[LS_MAX_DBS];
static uint32_t        g_db_count = 0;

void ls_vfs_reset_after_fork(void) {
    pthread_mutex_init(&g_db_mu, NULL);
    pthread_mutex_init(&g_vfs_mu, NULL);
}

static uint32_t db_lookup_by_path_locked(const char *path) {
    if (!path || !path[0]) return 0;
    for (uint32_t i = 0; i < g_db_count; i++) {
        if (strcmp(g_dbs[i].path, path) == 0) {
            return g_dbs[i].db_no;
        }
    }
    return 0;
}

uint32_t ls_db_get_or_create(const char *path, int fd_hint, int *is_new,
                             ls_db *out_db) {
    (void)fd_hint;
    if (is_new) *is_new = 0;
    if (!path || !path[0]) return 0;

    struct stat st;
    if (stat(path, &st) != 0) {
        return 0;
    }

    uint64_t dev = (uint64_t)st.st_dev;
    uint64_t ino = (uint64_t)st.st_ino;

    pthread_mutex_lock(&g_db_mu);
    for (uint32_t i = 0; i < g_db_count; i++) {
        if (g_dbs[i].dev == dev && g_dbs[i].ino == ino) {
            g_dbs[i].nref++;
            if (out_db) *out_db = g_dbs[i];
            uint32_t id = g_dbs[i].db_no;
            pthread_mutex_unlock(&g_db_mu);
            return id;
        }
    }
    if (g_db_count >= LS_MAX_DBS) {
        pthread_mutex_unlock(&g_db_mu);
        return 0;
    }

    ls_db *d = &g_dbs[g_db_count++];
    d->db_no = g_db_count; /* 1-based */
    d->dev = dev;
    d->ino = ino;
    d->maj = major(st.st_dev);
    d->min = minor(st.st_dev);
    snprintf(d->path, sizeof(d->path), "%s", path);
    d->nref = 1;
    if (is_new) *is_new = 1;
    if (out_db) *out_db = *d;
    uint32_t id = d->db_no;
    pthread_mutex_unlock(&g_db_mu);
    return id;
}

static uint32_t db_lookup_for_sidecar(const char *path, const char *suffix) {
    if (!path || !suffix) return 0;
    size_t plen = strlen(path);
    size_t slen = strlen(suffix);
    if (plen <= slen || strcmp(path + plen - slen, suffix) != 0) return 0;

    char main_path[PATH_MAX];
    size_t mlen = plen - slen;
    if (mlen >= sizeof(main_path)) mlen = sizeof(main_path) - 1;
    memcpy(main_path, path, mlen);
    main_path[mlen] = '\0';

    struct stat st;
    if (stat(main_path, &st) == 0) {
        uint64_t dev = (uint64_t)st.st_dev;
        uint64_t ino = (uint64_t)st.st_ino;
        pthread_mutex_lock(&g_db_mu);
        for (uint32_t i = 0; i < g_db_count; i++) {
            if (g_dbs[i].dev == dev && g_dbs[i].ino == ino) {
                uint32_t id = g_dbs[i].db_no;
                pthread_mutex_unlock(&g_db_mu);
                return id;
            }
        }
        uint32_t id = db_lookup_by_path_locked(main_path);
        pthread_mutex_unlock(&g_db_mu);
        return id;
    }
    return 0;
}

static uint8_t classify_role(int flags, const char *zName) {
    if (flags & SQLITE_OPEN_MAIN_DB)       return LS_ROLE_MAIN_DB;
    if (flags & SQLITE_OPEN_WAL)           return LS_ROLE_WAL;
    if (flags & SQLITE_OPEN_MAIN_JOURNAL)  return LS_ROLE_JOURNAL;
    if (flags & SQLITE_OPEN_SUPER_JOURNAL) return LS_ROLE_SUPER_JOURNAL;
    if (flags & (SQLITE_OPEN_TEMP_DB | SQLITE_OPEN_TEMP_JOURNAL |
                 SQLITE_OPEN_TRANSIENT_DB | SQLITE_OPEN_SUBJOURNAL)) {
        return LS_ROLE_TEMP;
    }
    if (zName) {
        size_t n = strlen(zName);
        if (n > 4 && strcmp(zName + n - 4, "-wal") == 0) return LS_ROLE_WAL;
        if (n > 8 && strcmp(zName + n - 8, "-journal") == 0) return LS_ROLE_JOURNAL;
    }
    return LS_ROLE_OTHER;
}

static uint8_t classify_path_role(const char *zName) {
    if (!zName) return LS_ROLE_OTHER;
    size_t n = strlen(zName);
    if (n > 4 && strcmp(zName + n - 4, "-wal") == 0) return LS_ROLE_WAL;
    if (n > 8 && strcmp(zName + n - 8, "-journal") == 0) return LS_ROLE_JOURNAL;
    if (n > 4 && strcmp(zName + n - 4, "-shm") == 0) return LS_ROLE_OTHER;
    return LS_ROLE_MAIN_DB;
}

/* ============================================================================
 * VFS Methods (v1, v2, v3)
 * ============================================================================ */

static int ls_vfs_open(sqlite3_vfs *pVfs, const char *zName,
                       sqlite3_file *pFile, int flags, int *pOutFlags) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    ls_file *f = (ls_file *)pFile;
    memset(f, 0, sizeof(ls_file));
    sqlite3_file *real = ls_file_real(f);

    int recording = ls_recorder_is_active();
    uint64_t ts = recording ? ls_mono_ns() : 0;
    int rc = base->xOpen(base, zName, real, flags, pOutFlags);
    uint64_t te = recording ? ls_mono_ns() : 0;

    uint8_t role = classify_role(flags, zName);
    if (rc != SQLITE_OK || real->pMethods == NULL) {
        /* Per SQLite VFS contract: leave pFile->pMethods = NULL on failure */
        pFile->pMethods = NULL;
        if (recording) {
            ls_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.t_start_ns = ts;
            ev.t_end_ns = te;
            ev.type = LS_EV_FILE_OPEN;
            ev.rc = rc;
            ev.tid = ls_gettid();
            ev.role = role;
            ev.a0 = (uint64_t)(uint32_t)flags;
            if (zName) snprintf(ev.text, sizeof(ev.text), "%s", zName);
            ls_recorder_emit(&ev, LS_CLS_CTX);
        }
        return rc;
    }

    f->base.pMethods = ls_io_methods_for_version(real->pMethods->iVersion);
    f->magic = LOCKSCOPE_FILE_MAGIC;
    f->file_no = ls_next_file_no();
    f->role = role;
    f->owner_pid = ls_recorder_pid();
    atomic_init(&f->conn, NULL);
    atomic_init(&f->bound_conns, 0);
    pthread_mutex_init(&f->shm_mu, NULL);
    atomic_init(&f->stat_reads, 0);
    atomic_init(&f->stat_writes, 0);
    atomic_init(&f->stat_bytes_r, 0);
    atomic_init(&f->stat_bytes_w, 0);
    atomic_init(&f->stat_syncs, 0);

    if (role == LS_ROLE_MAIN_DB && zName && zName[0]) {
        int is_new = 0;
        ls_db db_info;
        f->db_no = ls_db_get_or_create(zName, -1, &is_new, &db_info);
        if (is_new && recording) {
            ls_event dev;
            memset(&dev, 0, sizeof(dev));
            dev.t_start_ns = te;
            dev.t_end_ns = te;
            dev.type = LS_EV_DB_OPEN;
            dev.tid = ls_gettid();
            dev.db_no = db_info.db_no;
            dev.a0 = db_info.dev;
            dev.a1 = db_info.ino;
            dev.a2 = db_info.maj;
            dev.a3 = db_info.min;
            snprintf(dev.text, sizeof(dev.text), "%.*s",
                     (int)(sizeof(dev.text) - 1), db_info.path);
            ls_recorder_emit(&dev, LS_CLS_LOCK);
        }
    } else if (role == LS_ROLE_WAL && zName) {
        f->db_no = db_lookup_for_sidecar(zName, "-wal");
    } else if (role == LS_ROLE_JOURNAL && zName) {
        f->db_no = db_lookup_for_sidecar(zName, "-journal");
    }

    if (recording) {
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = ts;
        ev.t_end_ns = te;
        ev.type = LS_EV_FILE_OPEN;
        ev.rc = rc;
        ev.tid = ls_gettid();
        ev.file_no = f->file_no;
        ev.db_no = f->db_no;
        ev.role = role;
        ev.a0 = (uint64_t)(uint32_t)flags;
        if (zName) snprintf(ev.text, sizeof(ev.text), "%s", zName);
        ls_recorder_emit(&ev, LS_CLS_LOCK);
    }

    return rc;
}

static int ls_vfs_delete(sqlite3_vfs *pVfs, const char *zName, int syncDir) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    int rec = ls_recorder_is_active() && !g_ls_cfg.lock_only;
    uint64_t ts = rec ? ls_mono_ns() : 0;
    int rc = base->xDelete(base, zName, syncDir);
    if (rec) {
        uint64_t te = ls_mono_ns();
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = ts;
        ev.t_end_ns = te;
        ev.type = LS_EV_DELETE;
        ev.rc = rc;
        ev.tid = ls_gettid();
        ev.role = classify_path_role(zName);
        ev.a0 = syncDir ? 1u : 0u;
        if (zName) snprintf(ev.text, sizeof(ev.text), "%s", zName);
        ls_recorder_emit(&ev, LS_CLS_INFO);
    }
    return rc;
}

static int ls_vfs_access(sqlite3_vfs *pVfs, const char *zName, int flags, int *pResOut) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    return base->xAccess(base, zName, flags, pResOut);
}

static int ls_vfs_full_pathname(sqlite3_vfs *pVfs, const char *zName, int nOut, char *zOut) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    return base->xFullPathname(base, zName, nOut, zOut);
}

static void *ls_vfs_dlopen(sqlite3_vfs *pVfs, const char *zFilename) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    return base->xDlOpen ? base->xDlOpen(base, zFilename) : NULL;
}

static void ls_vfs_dlerror(sqlite3_vfs *pVfs, int nByte, char *zErrMsg) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    if (base->xDlError) base->xDlError(base, nByte, zErrMsg);
}

static void (*ls_vfs_dlsym(sqlite3_vfs *pVfs, void *pH, const char *zSym))(void) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    return base->xDlSym ? base->xDlSym(base, pH, zSym) : NULL;
}

static void ls_vfs_dlclose(sqlite3_vfs *pVfs, void *pHandle) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    if (base->xDlClose) base->xDlClose(base, pHandle);
}

static int ls_vfs_randomness(sqlite3_vfs *pVfs, int nByte, char *zOut) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    return base->xRandomness(base, nByte, zOut);
}

static int ls_vfs_sleep(sqlite3_vfs *pVfs, int microseconds) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    int rec = ls_recorder_is_active();
    uint64_t ts = rec ? ls_mono_ns() : 0;
    int rc = base->xSleep(base, microseconds);
    if (rec) {
        uint64_t te = ls_mono_ns();
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = ts;
        ev.t_end_ns = te;
        ev.type = LS_EV_SLEEP;
        ev.tid = ls_gettid();
        ev.conn_no = ls_tls_current_conn_no();
        ev.a0 = (uint64_t)(microseconds > 0 ? microseconds : 0);
        ls_recorder_emit(&ev, LS_CLS_INFO);
    }
    return rc;
}

static int ls_vfs_current_time(sqlite3_vfs *pVfs, double *prNow) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    return base->xCurrentTime(base, prNow);
}

static int ls_vfs_get_last_error(sqlite3_vfs *pVfs, int nBuf, char *zBuf) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    return base->xGetLastError(base, nBuf, zBuf);
}

static int ls_vfs_current_time_int64(sqlite3_vfs *pVfs, sqlite3_int64 *piNow) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    if (base->iVersion >= 2 && base->xCurrentTimeInt64) {
        return base->xCurrentTimeInt64(base, piNow);
    }
    double r = 0.0;
    int rc = base->xCurrentTime(base, &r);
    if (rc == SQLITE_OK) *piNow = (sqlite3_int64)(r * 86400000.0);
    return rc;
}

static int ls_vfs_set_system_call(sqlite3_vfs *pVfs, const char *zName,
                                  sqlite3_syscall_ptr pNewFunc) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    if (base->iVersion >= 3 && base->xSetSystemCall) {
        return base->xSetSystemCall(base, zName, pNewFunc);
    }
    return SQLITE_NOTFOUND;
}

static sqlite3_syscall_ptr ls_vfs_get_system_call(sqlite3_vfs *pVfs,
                                                  const char *zName) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    if (base->iVersion >= 3 && base->xGetSystemCall) {
        return base->xGetSystemCall(base, zName);
    }
    return NULL;
}

static const char *ls_vfs_next_system_call(sqlite3_vfs *pVfs,
                                           const char *zName) {
    sqlite3_vfs *base = (sqlite3_vfs *)pVfs->pAppData;
    if (base->iVersion >= 3 && base->xNextSystemCall) {
        return base->xNextSystemCall(base, zName);
    }
    return NULL;
}

/* ============================================================================
 * VFS Registration
 * ============================================================================ */

int ls_vfs_register(const char *base_vfs_name, int make_default,
                    const char **out_base_name) {
    pthread_mutex_lock(&g_vfs_mu);

    if (g_vfs_registered) {
        if (make_default) {
            sqlite3_vfs_register(&g_ls_vfs, 1);
        }
        if (out_base_name) *out_base_name = g_base_vfs ? g_base_vfs->zName : "unix";
        pthread_mutex_unlock(&g_vfs_mu);
        return SQLITE_OK;
    }

    const char *req_base = NULL;
    if (base_vfs_name && base_vfs_name[0]) {
        req_base = base_vfs_name;
    } else if (g_ls_cfg.base_vfs[0]) {
        req_base = g_ls_cfg.base_vfs;
    }

    sqlite3_vfs *base = sqlite3_vfs_find(req_base);
    if (base && strcmp(base->zName, LOCKSCOPE_VFS_NAME) == 0) {
        /* Avoid wrapping ourselves if already default */
        base = sqlite3_vfs_find("unix");
    }
    if (!base) {
        pthread_mutex_unlock(&g_vfs_mu);
        return SQLITE_ERROR;
    }

    g_base_vfs = base;
    memset(&g_ls_vfs, 0, sizeof(g_ls_vfs));
    g_ls_vfs.iVersion = base->iVersion < 3 ? base->iVersion : 3;
    g_ls_vfs.szOsFile = (int)LS_ROUND8(sizeof(ls_file)) + base->szOsFile;
    g_ls_vfs.mxPathname = base->mxPathname;
    g_ls_vfs.zName = LOCKSCOPE_VFS_NAME;
    g_ls_vfs.pAppData = base;

    g_ls_vfs.xOpen = ls_vfs_open;
    g_ls_vfs.xDelete = ls_vfs_delete;
    g_ls_vfs.xAccess = ls_vfs_access;
    g_ls_vfs.xFullPathname = ls_vfs_full_pathname;
    g_ls_vfs.xDlOpen = ls_vfs_dlopen;
    g_ls_vfs.xDlError = ls_vfs_dlerror;
    g_ls_vfs.xDlSym = ls_vfs_dlsym;
    g_ls_vfs.xDlClose = ls_vfs_dlclose;
    g_ls_vfs.xRandomness = ls_vfs_randomness;
    g_ls_vfs.xSleep = ls_vfs_sleep;
    g_ls_vfs.xCurrentTime = ls_vfs_current_time;
    g_ls_vfs.xGetLastError = ls_vfs_get_last_error;
    if (g_ls_vfs.iVersion >= 2) {
        g_ls_vfs.xCurrentTimeInt64 = ls_vfs_current_time_int64;
    }
    if (g_ls_vfs.iVersion >= 3) {
        g_ls_vfs.xSetSystemCall = ls_vfs_set_system_call;
        g_ls_vfs.xGetSystemCall = ls_vfs_get_system_call;
        g_ls_vfs.xNextSystemCall = ls_vfs_next_system_call;
    }

    int rc = sqlite3_vfs_register(&g_ls_vfs, make_default ? 1 : 0);
    if (rc == SQLITE_OK) {
        g_vfs_registered = 1;
        if (out_base_name) *out_base_name = base->zName;
    }
    pthread_mutex_unlock(&g_vfs_mu);
    return rc;
}
