/*
 * LockScope sqlite3_io_methods Wrapper (T1-02, T1-05).
 * Three static method tables (v1, v2, v3) forwarding every method verbatim,
 * with timing, shadow lock-state tracking, and event emission on lock/shm/sync/close.
 */

#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static uint32_t file_conn_no(ls_file *f) {
    if (atomic_load_explicit(&f->bound_conns, memory_order_relaxed) > 1) {
        return 0;
    }
    ls_conn *c = atomic_load_explicit(&f->conn, memory_order_acquire);
    return c ? c->conn_no : 0;
}

static int ls_io_close(sqlite3_file *pFile) {
    ls_file *f = (ls_file *)pFile;
    sqlite3_file *real = ls_file_real(f);

    uint8_t  imp_lvl = f->lvl;
    uint16_t imp_sh  = f->shm_shared;
    uint16_t imp_ex  = f->shm_excl;
    uint32_t fno     = f->file_no;
    uint32_t dno     = f->db_no;
    uint8_t  role    = f->role;

    ls_walpeek_on_unmap(f);

    int rec = ls_recorder_is_active();
    uint64_t ts = rec ? ls_mono_ns() : 0;
    int rc = real->pMethods->xClose(real);
    uint64_t te = rec ? ls_mono_ns() : 0;

    if (rec) {
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = ts;
        ev.t_end_ns = te;
        ev.type = LS_EV_FILE_CLOSE;
        ev.rc = rc;
        ev.tid = ls_gettid();
        ev.file_no = fno;
        ev.db_no = dno;
        ev.role = role;
        ev.lvl_before = imp_lvl;
        ev.a0 = imp_sh;
        ev.a1 = imp_ex;
        if (f->owner_pid != ls_recorder_pid()) {
            ev.flags |= LS_F_INHERITED;
        }
        ls_recorder_emit(&ev, LS_CLS_LOCK);
    }

    ls_conn *c = atomic_exchange_explicit(&f->conn, NULL, memory_order_acq_rel);
    if (c) ls_conn_unref(c);
    ls_mutex_destroy(&f->shm_mu);
    f->magic = 0;
    return rc;
}

static int ls_io_read(sqlite3_file *pFile, void *zBuf, int iAmt, sqlite3_int64 iOfst) {
    ls_file *f = (ls_file *)pFile;
    sqlite3_file *real = ls_file_real(f);
    int rc = real->pMethods->xRead(real, zBuf, iAmt, iOfst);
    if (iAmt > 0) {
        atomic_fetch_add_explicit(&f->stat_reads, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&f->stat_bytes_r, (uint64_t)iAmt, memory_order_relaxed);
    }
    return rc;
}

static int ls_io_write(sqlite3_file *pFile, const void *zBuf, int iAmt, sqlite3_int64 iOfst) {
    ls_file *f = (ls_file *)pFile;
    sqlite3_file *real = ls_file_real(f);
    int rc = real->pMethods->xWrite(real, zBuf, iAmt, iOfst);
    if (iAmt > 0) {
        atomic_fetch_add_explicit(&f->stat_writes, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&f->stat_bytes_w, (uint64_t)iAmt, memory_order_relaxed);
    }
    return rc;
}

static int ls_io_truncate(sqlite3_file *pFile, sqlite3_int64 size) {
    sqlite3_file *real = ls_file_real((ls_file *)pFile);
    return real->pMethods->xTruncate(real, size);
}

static int ls_io_sync(sqlite3_file *pFile, int flags) {
    ls_file *f = (ls_file *)pFile;
    sqlite3_file *real = ls_file_real(f);
    int rec = ls_recorder_is_active() && !g_ls_cfg.lock_only;
    uint64_t ts = rec ? ls_mono_ns() : 0;
    int rc = real->pMethods->xSync(real, flags);
    atomic_fetch_add_explicit(&f->stat_syncs, 1, memory_order_relaxed);
    if (rec) {
        uint64_t te = ls_mono_ns();
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = ts;
        ev.t_end_ns = te;
        ev.type = LS_EV_SYNC;
        ev.rc = rc;
        ev.tid = ls_gettid();
        ev.file_no = f->file_no;
        ev.db_no = f->db_no;
        ev.role = f->role;
        ev.a0 = (uint64_t)(uint32_t)flags;
        ls_recorder_emit(&ev, LS_CLS_INFO);
    }
    return rc;
}

static int ls_io_file_size(sqlite3_file *pFile, sqlite3_int64 *pSize) {
    sqlite3_file *real = ls_file_real((ls_file *)pFile);
    return real->pMethods->xFileSize(real, pSize);
}

static int ls_io_lock(sqlite3_file *pFile, int eLock) {
    ls_file *f = (ls_file *)pFile;
    sqlite3_file *real = ls_file_real(f);

    uint8_t lvl_before = f->lvl;
    int rec = ls_recorder_is_active();
    uint64_t ts = rec ? ls_mono_ns() : 0;
    int rc = real->pMethods->xLock(real, eLock);
    uint64_t te = rec ? ls_mono_ns() : 0;

    if (rc == SQLITE_OK) {
        f->lvl = (uint8_t)eLock;
    } else if ((rc & 0xff) == SQLITE_BUSY &&
               eLock == SQLITE_LOCK_EXCLUSIVE &&
               lvl_before == LS_LOCK_RESERVED) {
        /* SQLite unixLock acquires PENDING before failing EXCLUSIVE with BUSY */
        f->lvl = LS_LOCK_PENDING;
    }

    if (rec) {
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = ts;
        ev.t_end_ns = te;
        ev.type = LS_EV_LOCK;
        ev.rc = rc & 0xff;
        ev.a3 = (uint64_t)(uint32_t)rc;
        ev.tid = ls_gettid();
        ev.file_no = f->file_no;
        ev.db_no = f->db_no;
        ev.lvl_req = (uint8_t)eLock;
        ev.lvl_before = lvl_before;
        ev.lvl_after = f->lvl;
        if (f->owner_pid != ls_recorder_pid()) {
            ev.flags |= LS_F_INHERITED;
        }
        ls_fill_lock_ctx(f, &ev);
        ls_recorder_emit(&ev, LS_CLS_LOCK);
    }
    return rc;
}

static int ls_io_unlock(sqlite3_file *pFile, int eLock) {
    ls_file *f = (ls_file *)pFile;
    sqlite3_file *real = ls_file_real(f);

    uint8_t lvl_before = f->lvl;
    int rec = ls_recorder_is_active();
    uint64_t ts = rec ? ls_mono_ns() : 0;
    int rc = real->pMethods->xUnlock(real, eLock);
    uint64_t te = rec ? ls_mono_ns() : 0;

    if (rc == SQLITE_OK) {
        f->lvl = (uint8_t)eLock;
    }

    if (rec) {
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = ts;
        ev.t_end_ns = te;
        ev.type = LS_EV_UNLOCK;
        ev.rc = rc & 0xff;
        ev.tid = ls_gettid();
        ev.file_no = f->file_no;
        ev.db_no = f->db_no;
        ev.lvl_req = (uint8_t)eLock;
        ev.lvl_before = lvl_before;
        ev.lvl_after = f->lvl;
        if (f->owner_pid != ls_recorder_pid()) {
            ev.flags |= LS_F_INHERITED;
        }
        ls_fill_lock_ctx(f, &ev);
        ls_recorder_emit(&ev, LS_CLS_LOCK);
    }
    return rc;
}

static int ls_io_check_reserved_lock(sqlite3_file *pFile, int *pResOut) {
    ls_file *f = (ls_file *)pFile;
    sqlite3_file *real = ls_file_real(f);

    int rec = ls_recorder_is_active();
    uint64_t ts = rec ? ls_mono_ns() : 0;
    int rc = real->pMethods->xCheckReservedLock(real, pResOut);
    if (rec) {
        uint64_t te = ls_mono_ns();
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = ts;
        ev.t_end_ns = te;
        ev.type = LS_EV_CHKRES;
        ev.rc = rc & 0xff;
        ev.tid = ls_gettid();
        ev.file_no = f->file_no;
        ev.db_no = f->db_no;
        ev.conn_no = file_conn_no(f);
        ev.a0 = (pResOut && *pResOut) ? 1u : 0u;
        ls_recorder_emit(&ev, LS_CLS_LOCK);
    }
    return rc;
}

static int ls_io_file_control(sqlite3_file *pFile, int op, void *pArg) {
    ls_file *f = (ls_file *)pFile;
    sqlite3_file *real = ls_file_real(f);

    if (op == SQLITE_FCNTL_VFSNAME) {
        int rc = real->pMethods->xFileControl(real, op, pArg);
        if (rc == SQLITE_OK && pArg) {
            char **pz = (char **)pArg;
            if (*pz) {
                *pz = sqlite3_mprintf("%s/%z", LOCKSCOPE_VFS_NAME, *pz);
            } else {
                *pz = sqlite3_mprintf("%s", LOCKSCOPE_VFS_NAME);
            }
        }
        return rc;
    }

    int active = ls_recorder_is_active();
    int rec = active && !g_ls_cfg.lock_only;

    if (op == SQLITE_FCNTL_PRAGMA && pArg && active) {
        char **az = (char **)pArg;
        const char *pname = az[1] ? az[1] : "";
        const char *parg  = az[2] ? az[2] : "";

        /* Normalize pragma name to lowercase to reliably match locking_mode / journal_mode */
        char norm_name[49];
        size_t nlen = strlen(pname);
        if (nlen > 48) nlen = 48;
        for (size_t i = 0; i < nlen; i++) {
            norm_name[i] = (char)tolower((unsigned char)pname[i]);
        }
        norm_name[nlen] = '\0';

        int is_mode_pragma = (strcmp(norm_name, "locking_mode") == 0 ||
                              strcmp(norm_name, "journal_mode") == 0);

        if (rec || is_mode_pragma) {
            uint64_t ts = ls_mono_ns();
            int rc = real->pMethods->xFileControl(real, op, pArg);
            uint64_t te = ls_mono_ns();

            ls_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.t_start_ns = ts;
            ev.t_end_ns = te;
            ev.type = LS_EV_PRAGMA;
            ev.rc = rc;
            ev.tid = ls_get_tid();
            ev.file_no = f->file_no;
            ev.db_no = f->db_no;
            ev.conn_no = file_conn_no(f);
            memcpy(ev.text, norm_name, nlen);
            ev.text[nlen] = '\0';
            ev.a0 = nlen;
            if (parg[0] && nlen + 2 < LS_EVENT_TEXT_MAX) {
                size_t avail = LS_EVENT_TEXT_MAX - nlen - 2;
                size_t alen = strlen(parg);
                if (alen > avail) alen = avail;
                if (is_mode_pragma) {
                    for (size_t i = 0; i < alen; i++) {
                        ev.text[nlen + 1 + i] = (char)tolower((unsigned char)parg[i]);
                    }
                } else {
                    memcpy(ev.text + nlen + 1, parg, alen);
                }
                ev.text[nlen + 1 + alen] = '\0';
            }
            ls_recorder_emit(&ev, is_mode_pragma ? LS_CLS_LOCK : LS_CLS_INFO);
            return rc;
        }
    }

    int rc = real->pMethods->xFileControl(real, op, pArg);

    if (op == SQLITE_FCNTL_BUSYHANDLER && rec) {
        uint64_t now = ls_mono_ns();
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = now;
        ev.t_end_ns = now;
        ev.type = LS_EV_FCNTL_BUSY;
        ev.tid = ls_gettid();
        ev.file_no = f->file_no;
        ev.db_no = f->db_no;
        ev.conn_no = file_conn_no(f);
        ls_recorder_emit(&ev, LS_CLS_INFO);
    }

    return rc;
}

static int ls_io_sector_size(sqlite3_file *pFile) {
    sqlite3_file *real = ls_file_real((ls_file *)pFile);
    return real->pMethods->xSectorSize ? real->pMethods->xSectorSize(real) : 4096;
}

static int ls_io_device_characteristics(sqlite3_file *pFile) {
    sqlite3_file *real = ls_file_real((ls_file *)pFile);
    return real->pMethods->xDeviceCharacteristics
               ? real->pMethods->xDeviceCharacteristics(real)
               : 0;
}

/* ============================================================================
 * v2 WAL Shared-Memory Methods
 * ============================================================================ */

static int ls_io_shm_map(sqlite3_file *pFile, int iPg, int pgsz, int isWrite,
                         void volatile **pp) {
    ls_file *f = (ls_file *)pFile;
    sqlite3_file *real = ls_file_real(f);

    int rec = ls_recorder_is_active();
    uint64_t ts = rec ? ls_mono_ns() : 0;
    int rc = real->pMethods->xShmMap(real, iPg, pgsz, isWrite, pp);
    uint64_t te = rec ? ls_mono_ns() : 0;

    if (rc == SQLITE_OK && pp && *pp && iPg == 0) {
        ls_walpeek_on_map(f, iPg, pgsz, (void *)(uintptr_t)(*pp));
    }

    if (rec) {
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = ts;
        ev.t_end_ns = te;
        ev.type = LS_EV_SHM_MAP;
        ev.rc = rc & 0xff;
        ev.tid = ls_gettid();
        ev.file_no = f->file_no;
        ev.db_no = f->db_no;
        ev.conn_no = file_conn_no(f);
        ev.a0 = (uint64_t)(uint32_t)iPg;
        ev.a1 = (uint64_t)(uint32_t)pgsz;
        ev.a2 = isWrite ? 1u : 0u;
        ls_recorder_emit(&ev, LS_CLS_LOCK);
    }
    return rc;
}

static int ls_io_shm_lock(sqlite3_file *pFile, int offset, int n, int flags) {
    ls_file *f = (ls_file *)pFile;
    sqlite3_file *real = ls_file_real(f);

    uint16_t sh_before = f->shm_shared;
    uint16_t ex_before = f->shm_excl;

    int rec = ls_recorder_is_active();
    uint64_t ts = rec ? ls_mono_ns() : 0;
    int rc = real->pMethods->xShmLock(real, offset, n, flags);
    uint64_t te = rec ? ls_mono_ns() : 0;

    if (rc == SQLITE_OK && offset >= 0 && n > 0 && offset + n <= 8) {
        uint16_t mask = (uint16_t)(((1u << n) - 1u) << offset);
        if (flags & SQLITE_SHM_LOCK) {
            if (flags & SQLITE_SHM_EXCLUSIVE) {
                f->shm_excl |= mask;
            } else if (flags & SQLITE_SHM_SHARED) {
                f->shm_shared |= mask;
            }
        } else if (flags & SQLITE_SHM_UNLOCK) {
            if (flags & SQLITE_SHM_EXCLUSIVE) {
                f->shm_excl &= (uint16_t)~mask;
            } else if (flags & SQLITE_SHM_SHARED) {
                f->shm_shared &= (uint16_t)~mask;
            }
        }
    }

    if (rec) {
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = ts;
        ev.t_end_ns = te;
        ev.type = LS_EV_SHM_LOCK;
        ev.rc = rc & 0xff;
        ev.a3 = (uint64_t)(uint32_t)rc;
        ev.tid = ls_gettid();
        ev.file_no = f->file_no;
        ev.db_no = f->db_no;
        ev.shm_off = (uint8_t)offset;
        ev.shm_n = (uint8_t)n;
        ev.shm_flags = (uint8_t)flags;
        if (f->owner_pid != ls_recorder_pid()) {
            ev.flags |= LS_F_INHERITED;
        }
        ls_fill_lock_ctx(f, &ev);
        /* Note: ls_fill_lock_ctx sets a0 = sql_id; move sql_id to a2 for shm_lock */
        uint64_t sql_id = ev.a0;
        ev.a0 = sh_before;
        ev.a1 = ex_before;
        ev.a2 = sql_id;
        ls_recorder_emit(&ev, LS_CLS_LOCK);

        /* Trigger WAL peek on:
         * 1) failed shm_lock,
         * 2) checkpoint/write lock acquisition, or
         * 3) WAL_WRITE (slot 0) UNLOCK|EXCLUSIVE while any READ(k) bit (0xF8) is
         *    held in f->shm_shared (captures post-commit i_change/mx_frame for
         *    SQLITE_BUSY_SNAPSHOT evidence even when no lock returned BUSY). */
        int wal_write_unlock_with_reader =
            (offset == 0 &&
             (flags & SQLITE_SHM_UNLOCK) &&
             (flags & SQLITE_SHM_EXCLUSIVE) &&
             (f->shm_shared & 0xF8u) != 0);
        if (g_ls_cfg.wal_peek &&
            (rc != SQLITE_OK ||
             (offset <= 1 && (flags & SQLITE_SHM_LOCK)) ||
             wal_write_unlock_with_reader)) {
            ls_walpeek_sample(f, ev.conn_no);
        }
    }
    return rc;
}

static void ls_io_shm_barrier(sqlite3_file *pFile) {
    sqlite3_file *real = ls_file_real((ls_file *)pFile);
    real->pMethods->xShmBarrier(real);
}

static int ls_io_shm_unmap(sqlite3_file *pFile, int deleteFlag) {
    ls_file *f = (ls_file *)pFile;
    sqlite3_file *real = ls_file_real(f);

    /* Clear region 0 pointer BEFORE unmapping so no peek can ever UAF */
    ls_walpeek_on_unmap(f);

    int rec = ls_recorder_is_active();
    uint64_t ts = rec ? ls_mono_ns() : 0;
    int rc = real->pMethods->xShmUnmap(real, deleteFlag);
    uint64_t te = rec ? ls_mono_ns() : 0;

    if (rc == SQLITE_OK && deleteFlag) {
        f->shm_shared = 0;
        f->shm_excl = 0;
    }

    if (rec) {
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = ts;
        ev.t_end_ns = te;
        ev.type = LS_EV_SHM_UNMAP;
        ev.rc = rc & 0xff;
        ev.tid = ls_gettid();
        ev.file_no = f->file_no;
        ev.db_no = f->db_no;
        ev.conn_no = file_conn_no(f);
        ev.a0 = deleteFlag ? 1u : 0u;
        ls_recorder_emit(&ev, LS_CLS_LOCK);
    }
    return rc;
}

/* ============================================================================
 * v3 Memory-Mapped I/O Methods
 * ============================================================================ */

static int ls_io_fetch(sqlite3_file *pFile, sqlite3_int64 iOfst, int iAmt, void **pp) {
    sqlite3_file *real = ls_file_real((ls_file *)pFile);
    return real->pMethods->xFetch(real, iOfst, iAmt, pp);
}

static int ls_io_unfetch(sqlite3_file *pFile, sqlite3_int64 iOfst, void *p) {
    sqlite3_file *real = ls_file_real((ls_file *)pFile);
    return real->pMethods->xUnfetch(real, iOfst, p);
}

/* ============================================================================
 * Three static method tables (v1, v2, v3)
 * ============================================================================ */

static const sqlite3_io_methods ls_io_v1 = {
    1,
    ls_io_close,
    ls_io_read,
    ls_io_write,
    ls_io_truncate,
    ls_io_sync,
    ls_io_file_size,
    ls_io_lock,
    ls_io_unlock,
    ls_io_check_reserved_lock,
    ls_io_file_control,
    ls_io_sector_size,
    ls_io_device_characteristics,
    NULL, NULL, NULL, NULL,
    NULL, NULL
};

static const sqlite3_io_methods ls_io_v2 = {
    2,
    ls_io_close,
    ls_io_read,
    ls_io_write,
    ls_io_truncate,
    ls_io_sync,
    ls_io_file_size,
    ls_io_lock,
    ls_io_unlock,
    ls_io_check_reserved_lock,
    ls_io_file_control,
    ls_io_sector_size,
    ls_io_device_characteristics,
    ls_io_shm_map,
    ls_io_shm_lock,
    ls_io_shm_barrier,
    ls_io_shm_unmap,
    NULL, NULL
};

static const sqlite3_io_methods ls_io_v3 = {
    3,
    ls_io_close,
    ls_io_read,
    ls_io_write,
    ls_io_truncate,
    ls_io_sync,
    ls_io_file_size,
    ls_io_lock,
    ls_io_unlock,
    ls_io_check_reserved_lock,
    ls_io_file_control,
    ls_io_sector_size,
    ls_io_device_characteristics,
    ls_io_shm_map,
    ls_io_shm_lock,
    ls_io_shm_barrier,
    ls_io_shm_unmap,
    ls_io_fetch,
    ls_io_unfetch
};

const sqlite3_io_methods *ls_io_methods_for_version(int iversion) {
    if (iversion >= 3) return &ls_io_v3;
    if (iversion == 2) return &ls_io_v2;
    return &ls_io_v1;
}

int ls_io_is_our_methods(const sqlite3_io_methods *m) {
    return (m == &ls_io_v1 || m == &ls_io_v2 || m == &ls_io_v3);
}
