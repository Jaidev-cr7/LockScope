#ifndef LOCKSCOPE_H
#define LOCKSCOPE_H

/*
 * LockScope Public C API and Frozen Event Layout (Contract v1)
 * Frozen by Task T0-03. Any layout change bumps LOCKSCOPE_SCHEMA_VERSION
 * and requires regenerating fixtures and passing `make test-contract`.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LOCKSCOPE_VERSION        "0.1.0"
#define LOCKSCOPE_SCHEMA_VERSION 1
#define LOCKSCOPE_VFS_NAME       "lockscope"
#define LOCKSCOPE_FILE_MAGIC     0x4C534631u /* "LSF1" */
#define LOCKSCOPE_RING_MAGIC     0x4C535231u /* "LSR1" */

/* Environment variable names (C <- launcher) */
#define LS_ENV_MODE        "LOCKSCOPE_MODE"        /* off | passthrough | record */
#define LS_ENV_DIR         "LOCKSCOPE_DIR"         /* default ./lockscope-traces */
#define LS_ENV_RUN_ID      "LOCKSCOPE_RUN_ID"      /* optional run directory name */
#define LS_ENV_RING_CELLS  "LOCKSCOPE_RING_CELLS"  /* power of 2, default 16384, max 262144 */
#define LS_ENV_FLUSH_MS    "LOCKSCOPE_FLUSH_MS"    /* default 5 */
#define LS_ENV_SQL_MAX     "LOCKSCOPE_SQL_MAX"     /* default 192 */
#define LS_ENV_REDACT_SQL  "LOCKSCOPE_REDACT_SQL"  /* 0 | 1 */
#define LS_ENV_WAL_PEEK    "LOCKSCOPE_WAL_PEEK"    /* 0 | 1 (default 1) */
#define LS_ENV_DEFAULT_VFS "LOCKSCOPE_DEFAULT_VFS" /* 0 | 1 */
#define LS_ENV_BASE_VFS    "LOCKSCOPE_BASE_VFS"    /* optional base VFS name */
#define LS_ENV_RING_FILE   "LOCKSCOPE_RING_FILE"   /* 0 = anon, 1 = file-backed (default 1) */
#define LS_ENV_LOCK_ONLY   "LOCKSCOPE_LOCK_ONLY"   /* 0 | 1 */

/* Operating modes */
typedef enum ls_mode {
    LS_MODE_OFF         = 0,
    LS_MODE_PASSTHROUGH = 1,
    LS_MODE_RECORD      = 2
} ls_mode;

/* Event types */
typedef enum ls_event_type {
    LS_EV_NONE            = 0,
    /* Lifecycle */
    LS_EV_PROC_START      = 1,
    LS_EV_PROC_END        = 2,
    LS_EV_DROP_REPORT     = 3,
    LS_EV_RECORDER_STATS  = 4,
    LS_EV_FORK            = 5,
    /* Connection / DB / File */
    LS_EV_DB_OPEN         = 10,
    LS_EV_FILE_OPEN       = 11,
    LS_EV_FILE_CLOSE      = 12,
    LS_EV_CONN_OPEN       = 13,
    LS_EV_CONN_BIND       = 14,
    LS_EV_CONN_TAG        = 15,
    LS_EV_CONN_CLOSE      = 16,
    /* Locking & VFS */
    LS_EV_LOCK            = 20,
    LS_EV_UNLOCK          = 21,
    LS_EV_CHKRES          = 22,
    LS_EV_SHM_LOCK        = 23,
    LS_EV_SHM_MAP         = 24,
    LS_EV_SHM_UNMAP       = 25,
    LS_EV_WAL_PEEK        = 26,
    LS_EV_SLEEP           = 27,
    LS_EV_SYNC            = 28,
    LS_EV_DELETE          = 29,
    LS_EV_PRAGMA          = 30,
    LS_EV_FCNTL_BUSY      = 31,
    LS_EV_FILE_STATS      = 32,
    /* SQL / Transaction context */
    LS_EV_SQL_DEF         = 40,
    LS_EV_STMT_START      = 41,
    LS_EV_STMT_END        = 42,
    LS_EV_TXN             = 43,
    LS_EV_APP_ERROR       = 44,
    LS_EV_APP_NOTE        = 45
} ls_event_type;

/* Drop priority classes */
typedef enum ls_ev_class {
    LS_CLS_LOCK = 0,
    LS_CLS_CTX  = 1,
    LS_CLS_INFO = 2
} ls_ev_class;

/* File roles */
typedef enum ls_file_role {
    LS_ROLE_MAIN_DB       = 0,
    LS_ROLE_WAL           = 1,
    LS_ROLE_JOURNAL       = 2,
    LS_ROLE_SUPER_JOURNAL = 3,
    LS_ROLE_TEMP          = 4,
    LS_ROLE_OTHER         = 5
} ls_file_role;

/* SQL context confidence levels */
typedef enum ls_ctx_level {
    LS_CTX_N = 0, /* None */
    LS_CTX_M = 1, /* Multiple active statements */
    LS_CTX_S = 2, /* Single active statement */
    LS_CTX_E = 3  /* Exact wrapper-pushed context */
} ls_ctx_level;

/* Transaction state (mirrors SQLITE_TXN_*) */
typedef enum ls_txn_state {
    LS_TXN_NONE  = 0,
    LS_TXN_READ  = 1,
    LS_TXN_WRITE = 2,
    LS_TXN_UNK   = 3
} ls_txn_state;

/* Rollback lock levels (mirrors SQLITE_LOCK_*) */
typedef enum ls_lock_level {
    LS_LOCK_NONE      = 0,
    LS_LOCK_SHARED    = 1,
    LS_LOCK_RESERVED  = 2,
    LS_LOCK_PENDING   = 3,
    LS_LOCK_EXCLUSIVE = 4
} ls_lock_level;

/* Event flags bitmask */
#define LS_F_SQL_TRUNC       (1u << 0)
#define LS_F_PROBE_HINT      (1u << 1)
#define LS_F_RECOVERED       (1u << 2)
#define LS_F_CONN_CLOSING    (1u << 3)
#define LS_F_CONN_AMBIGUOUS  (1u << 4)
#define LS_F_INHERITED       (1u << 5)
#define LS_F_WAL_TORN        (1u << 6)
#define LS_F_AUTOCOMMIT      (1u << 7)

/*
 * Fixed-size event payload (<= 248 bytes so ls_cell fits cleanly in 256 bytes).
 * Producers fill this in-place without malloc or blocking.
 */
#define LS_EVENT_TEXT_MAX 112

typedef struct ls_event {
    uint64_t seq;            /* per-process attempt counter; gaps == dropped */
    uint64_t t_start_ns;     /* CLOCK_MONOTONIC before real call */
    uint64_t t_end_ns;       /* CLOCK_MONOTONIC after real call */
    uint16_t type;           /* ls_event_type */
    uint16_t flags;          /* LS_F_* */
    int32_t  rc;             /* primary SQLite rc (or extended in a3 if != rc) */
    uint32_t tid;            /* gettid() */
    uint32_t conn_no;        /* 0 = unbound */
    uint32_t file_no;        /* process-unique, never reused */
    uint32_t db_no;          /* process-unique db index */
    uint8_t  lvl_req;        /* rollback level requested or target */
    uint8_t  lvl_before;     /* shadow rollback level before call */
    uint8_t  lvl_after;      /* shadow rollback level after call */
    uint8_t  role;           /* ls_file_role */
    uint8_t  shm_off;        /* WAL shm offset */
    uint8_t  shm_n;          /* WAL shm count */
    uint8_t  shm_flags;      /* SQLITE_SHM_* flags */
    uint8_t  ctx_level;      /* ls_ctx_level */
    uint32_t stmt_no;        /* primary statement attribution (0 = none) */
    uint16_t active_stmts;   /* active statement count on connection */
    uint16_t txn_state;      /* ls_txn_state */
    uint64_t a0;             /* type-specific payload 0 */
    uint64_t a1;             /* type-specific payload 1 */
    uint64_t a2;             /* type-specific payload 2 */
    uint64_t a3;             /* type-specific payload 3 */
    char     text[LS_EVENT_TEXT_MAX]; /* NUL-terminated truncated text */
} ls_event;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(ls_event) <= 248, "ls_event must fit in 248 bytes (256B ring cell)");
#endif

typedef struct ls_stats {
    uint64_t events_emitted;
    uint64_t events_dropped;
    uint64_t dropped_lock;
    uint64_t dropped_ctx;
    uint64_t dropped_info;
    uint64_t flushes;
    uint32_t max_ring_fill;
    uint32_t ring_cells;
} ls_stats;

/* Export macro for shared library / DLL builds */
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

/* Forward declaration to avoid forcing sqlite3.h on non-SQLite callers */
struct sqlite3;

/* Public exported C API */
LS_EXPORT int      lockscope_install(const char *base_vfs_name, int make_default);
LS_EXPORT void     lockscope_set_context(const char *sql, uint64_t token);
LS_EXPORT void     lockscope_clear_context(void);
LS_EXPORT int      lockscope_tag_connection(struct sqlite3 *db, const char *tag);
LS_EXPORT int      lockscope_note_error(struct sqlite3 *db, int rc, const char *msg);
LS_EXPORT uint32_t lockscope_conn_id(struct sqlite3 *db);
LS_EXPORT void     lockscope_flush(void);
LS_EXPORT void     lockscope_get_stats(ls_stats *out);
LS_EXPORT void     lockscope_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif /* LOCKSCOPE_H */
