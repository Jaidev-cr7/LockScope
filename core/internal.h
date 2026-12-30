#ifndef LOCKSCOPE_INTERNAL_H
#define LOCKSCOPE_INTERNAL_H

/*
 * LockScope Internal Types, Ring Binary Layout, and Module Interfaces.
 *
 * ============================================================================
 * File-Backed Ring Buffer Binary Format (proc-<proc_id>.ring)
 * ============================================================================
 * Fixed 64-byte header at offset 0, followed by `cell_count` 256-byte cells.
 * All multi-byte integers are native little-endian (x86_64/aarch64 Linux).
 *
 * Header (64 bytes, offset 0..63):
 *   offset  0 (4B): uint32_t magic        = LOCKSCOPE_RING_MAGIC (0x4C535231 "LSR1")
 *   offset  4 (4B): uint32_t version      = LOCKSCOPE_SCHEMA_VERSION (1)
 *   offset  8 (4B): uint32_t cell_count   = power-of-2 capacity (default 16384)
 *   offset 12 (4B): uint32_t cell_size    = 256 (sizeof(ls_cell))
 *   offset 16 (8B): uint64_t flushed_upto = next ticket not yet flushed to JSONL
 *   offset 24 (16B): char    proc_id[16]  = 12-char hex NUL-terminated proc_id
 *   offset 40 (8B): uint64_t boot_mono_ns = CLOCK_MONOTONIC at recorder init
 *   offset 48 (8B): uint64_t pid          = process PID
 *   offset 56 (8B): uint64_t reserved     = 0
 *
 * Cells (starting at offset 64, `cell_count` * 256 bytes):
 *   Each ls_cell (256 bytes):
 *     offset  0 (8B): uint64_t turn       = Vyukov MPSC turn counter
 *     offset  8 (<=248B): ls_event ev     = frozen ls_event struct (include/lockscope.h)
 *     padding to 256 bytes.
 *
 * Crash recovery rule (used by analyzer/recover.py):
 *   For each cell index i in [0, cell_count):
 *     Read `turn` (uint64 at 64 + i*256).
 *     A cell contains a published, unconsumed event iff:
 *       turn > 0 && ((turn - 1) & (cell_count - 1)) == i && (turn - 1) >= flushed_upto
 *     Sort matching cells by ev.seq and emit with recovered=true (LS_F_RECOVERED).
 * ============================================================================
 */

#include "lockscope.h"
#include "platform.h"

#ifdef LOCKSCOPE_STATIC
#include "sqlite3.h"
#else
#include "sqlite3ext.h"
SQLITE_EXTENSION_INIT3
#endif

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#define LS_ROUND8(x) (((size_t)(x) + 7u) & ~(size_t)7u)
#define LS_MAX_STMTS_TRACKED 8
#define LS_DEFAULT_RING_CELLS 16384u
#define LS_MAX_RING_CELLS     262144u
#define LS_MIN_RING_CELLS     64u

/* ============================================================================
 * File-backed ring structures
 * ============================================================================ */

typedef struct ls_ring_hdr {
    uint32_t         magic;        /* LOCKSCOPE_RING_MAGIC (0x4C535231) */
    uint32_t         version;      /* LOCKSCOPE_SCHEMA_VERSION (1) */
    uint32_t         cell_count;   /* power of 2 */
    uint32_t         cell_size;    /* 256 */
    _Atomic uint64_t flushed_upto; /* next ticket not yet flushed */
    char             proc_id[16];  /* 12 hex chars + NUL */
    uint64_t         boot_mono_ns; /* CLOCK_MONOTONIC at init */
    uint64_t         pid;          /* getpid() */
    uint64_t         reserved;     /* 0 */
} ls_ring_hdr;

typedef struct ls_cell {
    _Atomic uint64_t turn;
    ls_event         ev;
    char             pad[256 - sizeof(_Atomic uint64_t) - sizeof(ls_event)];
} ls_cell;

_Static_assert(sizeof(ls_ring_hdr) == 64, "ls_ring_hdr must be exactly 64 bytes");
_Static_assert(sizeof(ls_cell) == 256, "ls_cell must be exactly 256 bytes");

/* ============================================================================
 * Configuration (parsed from environment variables)
 * ============================================================================ */

typedef struct ls_config {
    ls_mode  mode;
    char     dir[PATH_MAX];
    char     run_id[128];
    uint32_t ring_cells;
    uint32_t flush_ms;
    uint32_t sql_max;
    int      redact_sql;
    int      wal_peek;
    int      default_vfs;
    char     base_vfs[128];
    int      ring_file;
    int      lock_only;
} ls_config;

extern ls_config g_ls_cfg;

/* ============================================================================
 * Runtime entity structures
 * ============================================================================ */

typedef struct ls_db {
    uint32_t db_no;
    uint64_t dev;
    uint64_t ino;
    uint32_t maj;
    uint32_t min;
    char     path[PATH_MAX];
    uint32_t nref;
} ls_db;

typedef struct ls_stmt_slot {
    void    *stmt_ptr; /* opaque sqlite3_stmt* key (only compared, never deref'd after PROFILE) */
    uint32_t stmt_no;
    uint64_t sql_id;
    uint64_t start_ns;
    int      in_use;
    char     attach_alias[64]; /* non-empty when SQL is ATTACH ... AS <alias> */
} ls_stmt_slot;

typedef struct ls_conn {
    uint32_t         conn_no;        /* monotonic, never reused */
    _Atomic uint32_t refs;           /* refcount: registry + bound files + sql funcs */
    sqlite3         *db;             /* informational only; cleared on close */
    _Atomic int      closing;        /* 1 once SQLITE_TRACE_CLOSE fires */
    _Atomic uint32_t main_file_no;
    _Atomic uint32_t tid_open;
    _Atomic uint32_t active_stmts;
    _Atomic uint32_t last_txn_state;
    _Atomic uint64_t stmts_total;
    _Atomic uint32_t locks_without_trace; /* detect sqlite3_trace_v2 replacement */
    _Atomic int      trace_warned;
    uint64_t         open_ns;
    uint32_t         owner_pid;      /* detect fork inheritance */
    ls_mutex_t       mu;             /* protects stmts[] and tag */
    char             tag[64];
    ls_stmt_slot     stmts[LS_MAX_STMTS_TRACKED];
    struct ls_conn  *next;           /* registry linked list */
} ls_conn;

typedef struct ls_file {
    sqlite3_file       base;         /* MUST be first; base.pMethods = &ls_io_v{1,2,3} */
    uint32_t           magic;        /* LOCKSCOPE_FILE_MAGIC */
    uint32_t           file_no;      /* monotonic, never reused */
    uint32_t           db_no;        /* index in db table (0 if temp/anon) */
    uint8_t            role;         /* ls_file_role */
    uint32_t           owner_pid;    /* detect fork inheritance */
    _Atomic(ls_conn *) conn;         /* bound connection or NULL */
    _Atomic uint32_t   bound_conns;  /* >1 => shared-cache ambiguity */
    /* Shadow lock state (serialized by SQLite pager per file handle) */
    uint8_t            lvl;          /* shadow rollback level 0..4 */
    uint16_t           shm_shared;   /* shadow WAL shared lock bitmask */
    uint16_t           shm_excl;     /* shadow WAL excl lock bitmask */
    /* WAL-index region 0 pointer for read-only peek */
    ls_mutex_t         shm_mu;
    volatile uint32_t *shm0;
    int                shm0_sz;
    /* Per-file I/O stats (relaxed atomics) */
    _Atomic uint64_t   stat_reads;
    _Atomic uint64_t   stat_writes;
    _Atomic uint64_t   stat_bytes_r;
    _Atomic uint64_t   stat_bytes_w;
    _Atomic uint64_t   stat_syncs;
    /* Followed at LS_ROUND8(sizeof(ls_file)) by real sqlite3_file */
} ls_file;

static inline sqlite3_file *ls_file_real(ls_file *f) {
    return (sqlite3_file *)((char *)f + LS_ROUND8(sizeof(ls_file)));
}

/* ============================================================================
 * Hashing helpers (recorder.c); clocks/TIDs come from platform.h
 * ============================================================================ */

static inline uint32_t ls_gettid(void) {
    return ls_get_tid();
}

uint64_t ls_fnv1a_64(const void *data, size_t len);
void     ls_sha1_hex(const void *data, size_t len, char out_hex[41]);

/* ============================================================================
 * Config (ext_init.c)
 * ============================================================================ */

void ls_config_load_env(void);

/* ============================================================================
 * Recorder & Ring (recorder.c)
 * ============================================================================ */

typedef struct ls_ring {
    ls_ring_hdr     *hdr;
    ls_cell         *cells;
    uint32_t         cell_count;
    uint32_t         mask;
    ls_ring_map_t    map;
    _Alignas(64) _Atomic uint64_t enq_pos;
    _Alignas(64) _Atomic uint64_t deq_pos;
    _Alignas(64) _Atomic uint32_t max_fill;
} ls_ring;

/* Standalone ring operations (also unit-tested directly by t_ring.c) */
int  ls_ring_init(ls_ring *r, uint32_t cell_count, const char *file_path,
                  const char *proc_id, uint64_t boot_mono_ns, uint64_t pid);
void ls_ring_destroy(ls_ring *r, int unlink_file);
int  ls_ring_enqueue(ls_ring *r, const ls_event *ev);
int  ls_ring_dequeue(ls_ring *r, ls_event *out);
uint32_t ls_ring_fill(const ls_ring *r);

/* Process-global recorder lifecycle */
int  ls_recorder_init(const char *base_vfs_name, const char *inherited_from);
void ls_recorder_emit(ls_event *ev, ls_ev_class cls);
void ls_recorder_flush(void);
void ls_recorder_get_stats(ls_stats *out);
void ls_recorder_shutdown(const char *reason);
int  ls_recorder_is_active(void);
const char *ls_recorder_proc_id(void);
uint32_t ls_recorder_pid(void);

/* ============================================================================
 * JSON Writer (jsonw.c)
 * ============================================================================ */

/* Formats one ls_event as a single newline-terminated JSONL line into buf.
 * Returns number of bytes written (excluding NUL), or 0 if event skipped. */
size_t ls_json_format_event(char *buf, size_t cap, const ls_event *ev,
                            const char *proc_id);

size_t ls_json_format_proc_start(char *buf, size_t cap,
                                 const char *proc_id, uint64_t seq,
                                 uint64_t mono_ns, uint64_t real_ns,
                                 uint32_t tid, const char *boot_id,
                                 uint32_t pid, uint32_t ppid,
                                 uint64_t start_ticks, const char *pidns,
                                 const char *exe, const char *argv0,
                                 const char *sqlite_ver, const char *base_vfs,
                                 uint32_t ring_cells, uint32_t flush_ms,
                                 const char *mode, const char *inherited_from);

size_t ls_json_format_proc_end(char *buf, size_t cap,
                               const char *proc_id, uint64_t seq,
                               uint64_t mono_ns, uint32_t tid,
                               const char *reason, const ls_stats *st);

size_t ls_json_format_drop_report(char *buf, size_t cap,
                                  const char *proc_id, uint64_t seq,
                                  uint64_t mono_ns, uint32_t tid,
                                  uint64_t first_seq, uint64_t last_seq,
                                  uint64_t drop_lock, uint64_t drop_ctx,
                                  uint64_t drop_info, uint64_t since_ns);

size_t ls_json_format_recorder_stats(char *buf, size_t cap,
                                     const char *proc_id, uint64_t seq,
                                     uint64_t mono_ns, uint32_t tid,
                                     uint32_t ring_fill, uint64_t enq,
                                     uint64_t deq, uint64_t dropped,
                                     uint64_t flush_us_max);

/* ============================================================================
 * VFS & I/O (vfs.c, io.c)
 * ============================================================================ */

int ls_vfs_register(const char *base_vfs_name, int make_default,
                    const char **out_base_name);
const sqlite3_io_methods *ls_io_methods_for_version(int iversion);
int ls_io_is_our_methods(const sqlite3_io_methods *m);
uint32_t ls_db_get_or_create(const char *path, int fd_hint, int *is_new,
                             ls_db *out_db);
uint32_t ls_next_file_no(void);
void ls_vfs_reset_after_fork(void);

/* ============================================================================
 * Correlation (correlate.c)
 * ============================================================================ */

int      ls_correlate_install_auto_ext(void);
void     ls_correlate_bind_existing_db(sqlite3 *db);
ls_conn *ls_conn_ref(ls_conn *c);
void     ls_conn_unref(ls_conn *c);
ls_conn *ls_conn_find_by_db(sqlite3 *db);
void     ls_fill_lock_ctx(ls_file *f, ls_event *ev);
uint32_t ls_tls_current_conn_no(void);
void     ls_correlate_reset_after_fork(void);

/* ============================================================================
 * WAL Peek (walpeek.c)
 * ============================================================================ */

void ls_walpeek_on_map(ls_file *f, int iPg, int pgsz, void *pMem);
void ls_walpeek_on_unmap(ls_file *f);
void ls_walpeek_sample(ls_file *f, uint32_t conn_no);

#endif /* LOCKSCOPE_INTERNAL_H */
