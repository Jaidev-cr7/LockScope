/*
 * LockScope Connection <-> File <-> SQL Correlation Engine (T2-01, T2-02, T2-03).
 */

#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ============================================================================
 * Monotonic IDs & Connection Registry
 * ============================================================================ */

static _Atomic uint32_t g_next_conn_no = 1;
static _Atomic uint32_t g_next_stmt_no = 1;

static ls_mutex_t g_conn_reg_mu = LS_MUTEX_INITIALIZER;
static ls_conn   *g_conn_head   = NULL;

/* ============================================================================
 * TLS Context (ctx_level = E from lockscope_set_context) & last conn_no
 * ============================================================================ */

static LS_THREAD_LOCAL int      tls_ctx_active  = 0;
static LS_THREAD_LOCAL uint64_t tls_ctx_sql_id  = 0;
static LS_THREAD_LOCAL uint32_t tls_last_conn   = 0;

uint32_t ls_tls_current_conn_no(void) {
    return tls_last_conn;
}

/* ============================================================================
 * SQL Interning Table (lock-free deduplication of sql_def per process)
 * ============================================================================ */

#define LS_SQL_INTERN_BUCKETS 4096u
#define LS_SQL_INTERN_MASK    (LS_SQL_INTERN_BUCKETS - 1u)

static _Atomic uint64_t g_sql_seen[LS_SQL_INTERN_BUCKETS];

void ls_correlate_reset_after_fork(void) {
    ls_mutex_init(&g_conn_reg_mu);
    for (uint32_t i = 0; i < LS_SQL_INTERN_BUCKETS; i++) {
        atomic_store_explicit(&g_sql_seen[i], 0, memory_order_relaxed);
    }
    tls_ctx_active = 0;
    tls_last_conn = 0;
}

static int sql_intern_check_and_add(uint64_t sql_id) {
    if (sql_id == 0) return 0;
    uint32_t idx = (uint32_t)(sql_id & LS_SQL_INTERN_MASK);
    for (uint32_t probe = 0; probe < 32; probe++) {
        uint32_t slot = (idx + probe) & LS_SQL_INTERN_MASK;
        uint64_t cur = atomic_load_explicit(&g_sql_seen[slot], memory_order_relaxed);
        if (cur == sql_id) {
            return 0; /* Already seen (lock-free fast path) */
        }
        if (cur == 0) {
            if (atomic_compare_exchange_strong_explicit(
                    &g_sql_seen[slot], &cur, sql_id,
                    memory_order_relaxed, memory_order_relaxed)) {
                return 1; /* Newly interned */
            }
            if (cur == sql_id) {
                return 0;
            }
        }
    }
    /* Table probe full: overwrite primary slot and emit */
    atomic_store_explicit(&g_sql_seen[idx], sql_id, memory_order_relaxed);
    return 1;
}

/* SQL redactor: replaces '...' string literals and numeric/hex literals with '?' */
static size_t redact_sql(const char *src, char *dst, size_t cap) {
    if (cap == 0) return 0;
    size_t out = 0;
    const char *p = src;
    while (*p && out + 1 < cap) {
        if (*p == '\'') {
            dst[out++] = '?';
            p++;
            while (*p) {
                if (*p == '\'' && *(p + 1) == '\'') {
                    p += 2;
                } else if (*p == '\'') {
                    p++;
                    break;
                } else {
                    p++;
                }
            }
        } else if (isdigit((unsigned char)*p) &&
                   (p == src || (!isalnum((unsigned char)*(p - 1)) && *(p - 1) != '_'))) {
            dst[out++] = '?';
            if (*p == '0' && (*(p + 1) == 'x' || *(p + 1) == 'X')) {
                p += 2;
                while (*p && isxdigit((unsigned char)*p)) p++;
            } else {
                while (*p && (isdigit((unsigned char)*p) || *p == '.')) p++;
                if (*p == 'e' || *p == 'E') {
                    const char *q = p + 1;
                    if (*q == '+' || *q == '-') q++;
                    if (isdigit((unsigned char)*q)) {
                        p = q;
                        while (*p && isdigit((unsigned char)*p)) p++;
                    }
                }
            }
        } else {
            dst[out++] = *p++;
        }
    }
    dst[out] = '\0';
    return out;
}

static uint64_t intern_and_emit_sql(const char *sql) {
    if (!sql || !sql[0]) return 0;

    char redacted[512];
    const char *use_sql = sql;
    if (g_ls_cfg.redact_sql) {
        redact_sql(sql, redacted, sizeof(redacted));
        use_sql = redacted;
    }

    size_t slen = strlen(use_sql);
    uint64_t sql_id = ls_fnv1a_64(use_sql, slen);
    if (sql_id == 0) sql_id = 1;

    if (ls_recorder_is_active() && !g_ls_cfg.lock_only &&
        sql_intern_check_and_add(sql_id)) {
        uint64_t now = ls_mono_ns();
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = now;
        ev.t_end_ns = now;
        ev.type = LS_EV_SQL_DEF;
        ev.tid = ls_gettid();
        ev.a0 = sql_id;
        ev.a1 = (uint64_t)slen;

        size_t max_copy = g_ls_cfg.sql_max;
        if (max_copy == 0 || max_copy >= LS_EVENT_TEXT_MAX) {
            max_copy = LS_EVENT_TEXT_MAX - 1;
        }
        size_t copy_len = slen;
        if (copy_len > max_copy) {
            copy_len = max_copy;
            ev.flags |= LS_F_SQL_TRUNC;
        }
        memcpy(ev.text, use_sql, copy_len);
        ev.text[copy_len] = '\0';
        ls_recorder_emit(&ev, LS_CLS_CTX);
    }
    return sql_id;
}

/* ============================================================================
 * Connection Lifecycle
 * ============================================================================ */

ls_conn *ls_conn_ref(ls_conn *c) {
    if (c) {
        atomic_fetch_add_explicit(&c->refs, 1, memory_order_relaxed);
    }
    return c;
}

void ls_conn_unref(ls_conn *c) {
    if (!c) return;
    if (atomic_fetch_sub_explicit(&c->refs, 1, memory_order_acq_rel) == 1) {
        ls_mutex_destroy(&c->mu);
        free(c);
    }
}

ls_conn *ls_conn_find_by_db(sqlite3 *db) {
    if (!db) return NULL;
    ls_mutex_lock(&g_conn_reg_mu);
    for (ls_conn *c = g_conn_head; c; c = c->next) {
        if (c->db == db && !atomic_load_explicit(&c->closing, memory_order_acquire)) {
            ls_conn_ref(c);
            ls_mutex_unlock(&g_conn_reg_mu);
            return c;
        }
    }
    ls_mutex_unlock(&g_conn_reg_mu);
    return NULL;
}

static void conn_registry_add(ls_conn *c) {
    ls_mutex_lock(&g_conn_reg_mu);
    c->next = g_conn_head;
    g_conn_head = c;
    ls_mutex_unlock(&g_conn_reg_mu);
}

static void conn_registry_remove(ls_conn *c) {
    ls_mutex_lock(&g_conn_reg_mu);
    ls_conn **pp = &g_conn_head;
    while (*pp) {
        if (*pp == c) {
            *pp = c->next;
            c->next = NULL;
            break;
        }
        pp = &(*pp)->next;
    }
    ls_mutex_unlock(&g_conn_reg_mu);
}

/* ============================================================================
 * File <-> Connection Binding via SQLITE_FCNTL_FILE_POINTER
 * ============================================================================ */

static int bind_schema_file(sqlite3 *db, ls_conn *c, const char *zSchema,
                            const char *via) {
    sqlite3_file *pFile = NULL;
    int rc = sqlite3_file_control(db, zSchema, SQLITE_FCNTL_FILE_POINTER, &pFile);
    if (rc != SQLITE_OK || !pFile || !ls_io_is_our_methods(pFile->pMethods)) {
        return 0;
    }

    ls_file *f = (ls_file *)pFile;
    if (f->magic != LOCKSCOPE_FILE_MAGIC) {
        return 0;
    }

    ls_conn *existing = atomic_load_explicit(&f->conn, memory_order_acquire);
    if (existing == c) {
        return 1; /* Already bound to this connection */
    }

    uint32_t count = atomic_fetch_add_explicit(&f->bound_conns, 1, memory_order_acq_rel) + 1;
    if (count == 1) {
        ls_conn *expected = NULL;
        ls_conn_ref(c);
        if (!atomic_compare_exchange_strong_explicit(
                &f->conn, &expected, c,
                memory_order_release, memory_order_relaxed)) {
            ls_conn_unref(c);
        }
    }

    if (strcmp(zSchema, "main") == 0) {
        atomic_store_explicit(&c->main_file_no, f->file_no, memory_order_relaxed);
    }

    if (ls_recorder_is_active()) {
        uint64_t now = ls_mono_ns();
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = now;
        ev.t_end_ns = now;
        ev.type = LS_EV_CONN_BIND;
        ev.tid = ls_gettid();
        ev.conn_no = c->conn_no;
        ev.file_no = f->file_no;
        ev.db_no = f->db_no;
        ev.a0 = count;
        snprintf(ev.text, sizeof(ev.text), "%s", via ? via : "file_pointer");
        ls_recorder_emit(&ev, LS_CLS_LOCK);
    }
    return 1;
}

/* ============================================================================
 * Transaction State Helper
 * ============================================================================ */

static uint16_t query_txn_state(sqlite3 *db) {
    if (!db) return LS_TXN_UNK;
#ifndef LOCKSCOPE_STATIC
    if (!sqlite3_api || !sqlite3_api->txn_state) return LS_TXN_UNK;
#endif
    int st = sqlite3_txn_state(db, NULL);
    switch (st) {
        case SQLITE_TXN_NONE:  return LS_TXN_NONE;
        case SQLITE_TXN_READ:  return LS_TXN_READ;
        case SQLITE_TXN_WRITE: return LS_TXN_WRITE;
        default:               return LS_TXN_UNK;
    }
}

static uint16_t update_and_emit_txn_state(sqlite3 *db, ls_conn *c) {
    uint16_t cur = query_txn_state(db);
    uint32_t prev = atomic_exchange_explicit(&c->last_txn_state, cur, memory_order_relaxed);
    if (prev != cur && ls_recorder_is_active() && !g_ls_cfg.lock_only) {
        uint64_t now = ls_mono_ns();
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = now;
        ev.t_end_ns = now;
        ev.type = LS_EV_TXN;
        ev.tid = ls_gettid();
        ev.conn_no = c->conn_no;
        ev.a0 = prev;
        ev.a1 = cur;
        ls_recorder_emit(&ev, LS_CLS_CTX);
    }
    return cur;
}

/* ============================================================================
 * ATTACH [DATABASE] <expr> AS <alias> Parser
 * ============================================================================ */

static const char *skip_ws_and_comments(const char *p) {
    while (*p) {
        while (*p && isspace((unsigned char)*p)) p++;
        if (p[0] == '-' && p[1] == '-') {
            p += 2;
            while (*p && *p != '\n') p++;
        } else if (p[0] == '/' && p[1] == '*') {
            p += 2;
            while (*p && !(p[0] == '*' && p[1] == '/')) p++;
            if (*p) p += 2;
        } else {
            break;
        }
    }
    return p;
}

static int ci_word_match(const char *p, const char *word) {
    while (*word) {
        if (tolower((unsigned char)*p) != tolower((unsigned char)*word)) return 0;
        p++;
        word++;
    }
    return (*p == '\0' || (!isalnum((unsigned char)*p) && *p != '_'));
}

/* Parses `<alias>` from `ATTACH [DATABASE] <expr> AS <alias>`. Returns 1 if matched. */
static int parse_attach_alias(const char *sql, char *out, size_t cap) {
    if (!sql || !out || cap < 2) return 0;
    out[0] = '\0';

    const char *p = skip_ws_and_comments(sql);
    if (!ci_word_match(p, "ATTACH")) return 0;
    p += 6;

    /* Scan forward for standalone AS keyword, skipping string literals */
    const char *as_pos = NULL;
    while (*p) {
        if (*p == '\'' || *p == '"') {
            char q = *p++;
            while (*p) {
                if (*p == q && *(p + 1) == q) {
                    p += 2;
                } else if (*p == q) {
                    p++;
                    break;
                } else {
                    p++;
                }
            }
            continue;
        }
        if ((p == sql || (!isalnum((unsigned char)*(p - 1)) && *(p - 1) != '_')) &&
            ci_word_match(p, "AS")) {
            as_pos = p + 2;
        }
        p++;
    }
    if (!as_pos) return 0;

    p = skip_ws_and_comments(as_pos);
    if (!*p) return 0;

    size_t len = 0;
    if (*p == '"' || *p == '\'' || *p == '`' || *p == '[') {
        char close_q = (*p == '[') ? ']' : *p;
        p++;
        while (*p && len + 1 < cap) {
            if (*p == close_q) {
                if (close_q != ']' && *(p + 1) == close_q) {
                    out[len++] = close_q;
                    p += 2;
                    continue;
                }
                break;
            }
            out[len++] = *p++;
        }
    } else {
        while (*p && (isalnum((unsigned char)*p) || *p == '_' || (unsigned char)*p >= 0x80) &&
               len + 1 < cap) {
            out[len++] = *p++;
        }
    }
    out[len] = '\0';
    return len > 0 ? 1 : 0;
}

/* ============================================================================
 * sqlite3_trace_v2 Callback
 * ============================================================================ */

static int ls_trace_cb(unsigned mask, void *ctx, void *p, void *x) {
    ls_conn *c = (ls_conn *)ctx;
    if (!c) return 0;

    /* Reset trace_v2 replacement detector on every trace callback */
    atomic_store_explicit(&c->locks_without_trace, 0, memory_order_relaxed);

    if (mask == SQLITE_TRACE_STMT) {
        sqlite3_stmt *stmt = (sqlite3_stmt *)p;
        sqlite3 *db = c->db;
        tls_last_conn = c->conn_no;

        /* Lazy bind main file if it wasn't open yet at auto-extension time */
        if (db && atomic_load_explicit(&c->main_file_no, memory_order_relaxed) == 0) {
            bind_schema_file(db, c, "main", "file_pointer");
        }

        const char *sql = stmt ? sqlite3_sql(stmt) : NULL;
        uint64_t sql_id = intern_and_emit_sql(sql);
        uint32_t stmt_no = atomic_fetch_add_explicit(&g_next_stmt_no, 1, memory_order_relaxed);
        int emit_stmt = ls_recorder_is_active() && !g_ls_cfg.lock_only;
        uint64_t now = emit_stmt ? ls_mono_ns() : 0;

        char attach_alias[64];
        if (!parse_attach_alias(sql, attach_alias, sizeof(attach_alias))) {
            attach_alias[0] = '\0';
        }

        ls_mutex_lock(&c->mu);
        int slot = -1;
        for (int i = 0; i < LS_MAX_STMTS_TRACKED; i++) {
            if (!c->stmts[i].in_use) {
                slot = i;
                break;
            }
        }
        if (slot < 0) slot = 0; /* Evict oldest slot if > 8 concurrent cursors */
        c->stmts[slot].stmt_ptr = stmt;
        c->stmts[slot].stmt_no = stmt_no;
        c->stmts[slot].sql_id = sql_id;
        c->stmts[slot].start_ns = now;
        c->stmts[slot].in_use = 1;
        snprintf(c->stmts[slot].attach_alias, sizeof(c->stmts[slot].attach_alias),
                 "%s", attach_alias);

        uint32_t active = 0;
        for (int i = 0; i < LS_MAX_STMTS_TRACKED; i++) {
            if (c->stmts[i].in_use) active++;
        }
        atomic_store_explicit(&c->active_stmts, active, memory_order_release);
        ls_mutex_unlock(&c->mu);

        atomic_fetch_add_explicit(&c->stmts_total, 1, memory_order_relaxed);
        uint16_t txn = update_and_emit_txn_state(db, c);

        if (emit_stmt) {
            ls_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.t_start_ns = now;
            ev.t_end_ns = now;
            ev.type = LS_EV_STMT_START;
            ev.tid = ls_get_tid();
            ev.conn_no = c->conn_no;
            ev.stmt_no = stmt_no;
            ev.a0 = sql_id;
            ev.txn_state = txn;
            ev.active_stmts = (uint16_t)active;
            if (db && sqlite3_get_autocommit(db)) {
                ev.flags |= LS_F_AUTOCOMMIT;
            }
            ls_recorder_emit(&ev, LS_CLS_CTX);
        }
    } else if (mask == SQLITE_TRACE_PROFILE) {
        sqlite3_stmt *stmt = (sqlite3_stmt *)p;
        int64_t dur_ns = x ? *(int64_t *)x : 0;
        sqlite3 *db = c->db;
        uint32_t stmt_no = 0;
        char attach_alias[64];
        attach_alias[0] = '\0';

        ls_mutex_lock(&c->mu);
        for (int i = 0; i < LS_MAX_STMTS_TRACKED; i++) {
            if (c->stmts[i].in_use && c->stmts[i].stmt_ptr == stmt) {
                stmt_no = c->stmts[i].stmt_no;
                if (c->stmts[i].attach_alias[0]) {
                    snprintf(attach_alias, sizeof(attach_alias), "%s",
                             c->stmts[i].attach_alias);
                }
                c->stmts[i].in_use = 0;
                c->stmts[i].stmt_ptr = NULL;
                c->stmts[i].attach_alias[0] = '\0';
                break;
            }
        }
        uint32_t active = 0;
        for (int i = 0; i < LS_MAX_STMTS_TRACKED; i++) {
            if (c->stmts[i].in_use) active++;
        }
        atomic_store_explicit(&c->active_stmts, active, memory_order_release);
        ls_mutex_unlock(&c->mu);

        /* Bind attached database file handle when ATTACH completes */
        if (db && attach_alias[0]) {
            bind_schema_file(db, c, attach_alias, "attach");
        }

        uint16_t txn = update_and_emit_txn_state(db, c);

        if (ls_recorder_is_active() && !g_ls_cfg.lock_only) {
            uint64_t now = ls_mono_ns();
            ls_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.t_start_ns = now;
            ev.t_end_ns = now;
            ev.type = LS_EV_STMT_END;
            ev.tid = ls_get_tid();
            ev.conn_no = c->conn_no;
            ev.stmt_no = stmt_no;
            ev.a0 = dur_ns > 0 ? (uint64_t)dur_ns : 0;
            ev.txn_state = txn;
            ev.active_stmts = (uint16_t)active;
            ls_recorder_emit(&ev, LS_CLS_INFO);
        }
    } else if (mask == SQLITE_TRACE_CLOSE) {
        if (atomic_exchange_explicit(&c->closing, 1, memory_order_acq_rel) == 0) {
            c->db = NULL;
            conn_registry_remove(c);

            if (ls_recorder_is_active()) {
                uint64_t now = ls_mono_ns();
                ls_event ev;
                memset(&ev, 0, sizeof(ev));
                ev.t_start_ns = now;
                ev.t_end_ns = now;
                ev.type = LS_EV_CONN_CLOSE;
                ev.tid = ls_get_tid();
                ev.conn_no = c->conn_no;
                ev.a0 = c->open_ns;
                ev.a1 = atomic_load_explicit(&c->stmts_total, memory_order_relaxed);
                ls_recorder_emit(&ev, LS_CLS_LOCK);
            }

            ls_conn_unref(c);
        }
    }

    return 0;
}

/* ============================================================================
 * Per-Connection SQL Functions
 * ============================================================================ */

static void sql_func_destroy(void *pApp) {
    ls_conn *c = (ls_conn *)pApp;
    /* Fallback cleanup if application replaced sqlite3_trace_v2 so TRACE_CLOSE never fired */
    if (c && atomic_exchange_explicit(&c->closing, 1, memory_order_acq_rel) == 0) {
        c->db = NULL;
        conn_registry_remove(c);

        if (ls_recorder_is_active()) {
            uint64_t now = ls_mono_ns();
            ls_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.t_start_ns = now;
            ev.t_end_ns = now;
            ev.type = LS_EV_CONN_CLOSE;
            ev.tid = ls_get_tid();
            ev.conn_no = c->conn_no;
            ev.a0 = c->open_ns;
            ev.a1 = atomic_load_explicit(&c->stmts_total, memory_order_relaxed);
            ls_recorder_emit(&ev, LS_CLS_LOCK);
        }

        ls_conn_unref(c);
    }
    ls_conn_unref(c);
}

static void sql_fn_conn_id(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void)argc;
    (void)argv;
    ls_conn *c = (ls_conn *)sqlite3_user_data(ctx);
    sqlite3_result_int64(ctx, c ? (sqlite3_int64)c->conn_no : 0);
}

static void sql_fn_tag(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    ls_conn *c = (ls_conn *)sqlite3_user_data(ctx);
    if (!c || argc < 1) {
        sqlite3_result_null(ctx);
        return;
    }
    const unsigned char *txt = sqlite3_value_text(argv[0]);
    const char *tag = txt ? (const char *)txt : "";

    ls_mutex_lock(&c->mu);
    snprintf(c->tag, sizeof(c->tag), "%s", tag);
    ls_mutex_unlock(&c->mu);

    if (ls_recorder_is_active()) {
        uint64_t now = ls_mono_ns();
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = now;
        ev.t_end_ns = now;
        ev.type = LS_EV_CONN_TAG;
        ev.tid = ls_gettid();
        ev.conn_no = c->conn_no;
        snprintf(ev.text, sizeof(ev.text), "%s", tag);
        ls_recorder_emit(&ev, LS_CLS_LOCK);
    }
    sqlite3_result_int64(ctx, (sqlite3_int64)c->conn_no);
}

static void sql_fn_note(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    ls_conn *c = (ls_conn *)sqlite3_user_data(ctx);
    if (argc >= 1 && ls_recorder_is_active()) {
        const unsigned char *txt = sqlite3_value_text(argv[0]);
        uint64_t now = ls_mono_ns();
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = now;
        ev.t_end_ns = now;
        ev.type = LS_EV_APP_NOTE;
        ev.tid = ls_gettid();
        ev.conn_no = c ? c->conn_no : 0;
        if (txt) snprintf(ev.text, sizeof(ev.text), "%s", (const char *)txt);
        ls_recorder_emit(&ev, LS_CLS_INFO);
    }
    sqlite3_result_null(ctx);
}

/* ============================================================================
 * Auto-Extension Callback
 * ============================================================================ */

static void attach_to_db(sqlite3 *db) {
    if (!db || g_ls_cfg.mode != LS_MODE_RECORD) return;

    /* Avoid double-registering on the same db handle */
    ls_conn *existing = ls_conn_find_by_db(db);
    if (existing) {
        ls_conn_unref(existing);
        return;
    }

    ls_conn *c = (ls_conn *)calloc(1, sizeof(ls_conn));
    if (!c) return;

    c->conn_no = atomic_fetch_add_explicit(&g_next_conn_no, 1, memory_order_relaxed);
    atomic_init(&c->refs, 1); /* Registry + TRACE_CLOSE ref */
    c->db = db;
    atomic_init(&c->closing, 0);
    atomic_init(&c->main_file_no, 0);
    uint32_t tid = ls_gettid();
    atomic_init(&c->tid_open, tid);
    atomic_init(&c->active_stmts, 0);
    atomic_init(&c->last_txn_state, LS_TXN_NONE);
    atomic_init(&c->stmts_total, 0);
    atomic_init(&c->locks_without_trace, 0);
    atomic_init(&c->trace_warned, 0);
    c->open_ns = ls_mono_ns();
    c->owner_pid = ls_recorder_pid();
    ls_mutex_init(&c->mu);

    conn_registry_add(c);

    if (ls_recorder_is_active()) {
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = c->open_ns;
        ev.t_end_ns = c->open_ns;
        ev.type = LS_EV_CONN_OPEN;
        ev.tid = tid;
        ev.conn_no = c->conn_no;
        ev.a0 = tid;
        ev.a1 = (uint64_t)(uintptr_t)db;
        ls_recorder_emit(&ev, LS_CLS_LOCK);
    }

    /* Bind main file if already opened through our VFS */
    bind_schema_file(db, c, "main", "file_pointer");

    /* Install trace_v2 for statement/txn/close lifecycle */
    sqlite3_trace_v2(db, SQLITE_TRACE_STMT | SQLITE_TRACE_PROFILE | SQLITE_TRACE_CLOSE,
                     ls_trace_cb, c);

    /* Register SQL helper functions (each holds a ref released by xDestroy) */
    sqlite3_create_function_v2(db, "lockscope_conn_id", 0, SQLITE_UTF8,
                               ls_conn_ref(c), sql_fn_conn_id, NULL, NULL,
                               sql_func_destroy);
    sqlite3_create_function_v2(db, "lockscope_tag", 1, SQLITE_UTF8,
                               ls_conn_ref(c), sql_fn_tag, NULL, NULL,
                               sql_func_destroy);
    sqlite3_create_function_v2(db, "lockscope_note", 1, SQLITE_UTF8,
                               ls_conn_ref(c), sql_fn_note, NULL, NULL,
                               sql_func_destroy);
}

static int ls_auto_ext_cb(sqlite3 *db, char **pzErrMsg,
                          const sqlite3_api_routines *pApi) {
    (void)pzErrMsg;
    (void)pApi;
    attach_to_db(db);
    return SQLITE_OK;
}

int ls_correlate_install_auto_ext(void) {
    union {
        int (*fn)(sqlite3 *, char **, const sqlite3_api_routines *);
        void (*raw)(void);
    } u;
    u.fn = ls_auto_ext_cb;
    return sqlite3_auto_extension(u.raw);
}

void ls_correlate_bind_existing_db(sqlite3 *db) {
    attach_to_db(db);
}

/* ============================================================================
 * Lock Event Context Filler (called from io.c on xLock/xUnlock/xShmLock)
 * ============================================================================ */

static void check_trace_replaced(ls_conn *c, const ls_event *ev) {
    if ((ev->type == LS_EV_LOCK || ev->type == LS_EV_SHM_LOCK) &&
        ev->active_stmts == 0 && ev->ctx_level == LS_CTX_N &&
        !atomic_load_explicit(&c->closing, memory_order_acquire)) {
        uint32_t n = atomic_fetch_add_explicit(&c->locks_without_trace, 1,
                                               memory_order_relaxed) + 1;
        if (n >= 8 &&
            !atomic_exchange_explicit(&c->trace_warned, 1, memory_order_acq_rel)) {
            if (ls_recorder_is_active()) {
                uint64_t now = ls_mono_ns();
                ls_event note;
                memset(&note, 0, sizeof(note));
                note.t_start_ns = now;
                note.t_end_ns = now;
                note.type = LS_EV_APP_NOTE;
                note.tid = ls_get_tid();
                note.conn_no = c->conn_no;
                snprintf(note.text, sizeof(note.text), "trace_v2_replaced_suspected");
                ls_recorder_emit(&note, LS_CLS_INFO);
            }
        }
    }
}

void ls_fill_lock_ctx(ls_file *f, ls_event *ev) {
    uint32_t bound = atomic_load_explicit(&f->bound_conns, memory_order_relaxed);
    if (bound > 1) {
        ev->conn_no = 0;
        ev->flags |= LS_F_CONN_AMBIGUOUS;
        ev->ctx_level = tls_ctx_active ? LS_CTX_E : LS_CTX_N;
        if (tls_ctx_active) ev->a0 = tls_ctx_sql_id;
        ev->txn_state = LS_TXN_UNK;
        return;
    }

    ls_conn *c = atomic_load_explicit(&f->conn, memory_order_acquire);
    if (!c) {
        ev->conn_no = 0;
        ev->ctx_level = tls_ctx_active ? LS_CTX_E : LS_CTX_N;
        if (tls_ctx_active) ev->a0 = tls_ctx_sql_id;
        ev->txn_state = LS_TXN_UNK;
        return;
    }

    ev->conn_no = c->conn_no;
    tls_last_conn = c->conn_no;
    if (atomic_load_explicit(&c->closing, memory_order_acquire)) {
        ev->flags |= LS_F_CONN_CLOSING;
    }
    ev->txn_state = (uint16_t)atomic_load_explicit(&c->last_txn_state, memory_order_relaxed);

    if (tls_ctx_active) {
        ev->ctx_level = LS_CTX_E;
        ev->a0 = tls_ctx_sql_id;
        ev->active_stmts = (uint16_t)atomic_load_explicit(&c->active_stmts, memory_order_relaxed);
        return;
    }

    if (atomic_load_explicit(&c->active_stmts, memory_order_acquire) == 0) {
        ev->active_stmts = 0;
        ev->ctx_level = LS_CTX_N;
        check_trace_replaced(c, ev);
        return;
    }

    ls_mutex_lock(&c->mu);
    uint32_t count = 0;
    uint32_t first_no = 0, second_no = 0, third_no = 0;
    uint64_t first_sql = 0;
    for (int i = 0; i < LS_MAX_STMTS_TRACKED; i++) {
        if (c->stmts[i].in_use) {
            count++;
            if (count == 1) {
                first_no = c->stmts[i].stmt_no;
                first_sql = c->stmts[i].sql_id;
            } else if (count == 2) {
                second_no = c->stmts[i].stmt_no;
            } else if (count == 3) {
                third_no = c->stmts[i].stmt_no;
            }
        }
    }
    ls_mutex_unlock(&c->mu);

    ev->active_stmts = (uint16_t)count;
    if (count == 0) {
        ev->ctx_level = LS_CTX_N;
        check_trace_replaced(c, ev);
    } else if (count == 1) {
        ev->ctx_level = LS_CTX_S;
        ev->stmt_no = first_no;
        ev->a0 = first_sql;
    } else {
        ev->ctx_level = LS_CTX_M;
        ev->stmt_no = first_no;
        ev->a0 = first_sql;
        ev->a1 = second_no;
        ev->a2 = third_no;
    }
}

/* ============================================================================
 * Public C API for Context, Tagging, Errors, and Connection ID
 * ============================================================================ */

void lockscope_set_context(const char *sql, uint64_t token) {
    (void)token;
    tls_ctx_active = 1;
    tls_ctx_sql_id = sql ? intern_and_emit_sql(sql) : 0;
}

void lockscope_clear_context(void) {
    tls_ctx_active = 0;
    tls_ctx_sql_id = 0;
}

int lockscope_tag_connection(struct sqlite3 *db, const char *tag) {
    ls_conn *c = ls_conn_find_by_db(db);
    if (!c) return SQLITE_NOTFOUND;

    const char *t = tag ? tag : "";
    ls_mutex_lock(&c->mu);
    snprintf(c->tag, sizeof(c->tag), "%s", t);
    ls_mutex_unlock(&c->mu);

    if (ls_recorder_is_active()) {
        uint64_t now = ls_mono_ns();
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.t_start_ns = now;
        ev.t_end_ns = now;
        ev.type = LS_EV_CONN_TAG;
        ev.tid = ls_gettid();
        ev.conn_no = c->conn_no;
        snprintf(ev.text, sizeof(ev.text), "%s", t);
        ls_recorder_emit(&ev, LS_CLS_LOCK);
    }

    ls_conn_unref(c);
    return SQLITE_OK;
}

int lockscope_note_error(struct sqlite3 *db, int rc, const char *msg) {
    if (!ls_recorder_is_active()) return SQLITE_OK;
    uint32_t conn_no = 0;
    ls_conn *c = ls_conn_find_by_db(db);
    if (c) {
        conn_no = c->conn_no;
        ls_conn_unref(c);
    }

    uint64_t now = ls_mono_ns();
    ls_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.t_start_ns = now;
    ev.t_end_ns = now;
    ev.type = LS_EV_APP_ERROR;
    ev.tid = ls_gettid();
    ev.conn_no = conn_no;
    ev.rc = rc & 0xff;
    ev.a3 = (uint64_t)(uint32_t)rc;
    if (msg) {
        snprintf(ev.text, sizeof(ev.text), "%s", msg);
    }
    ls_recorder_emit(&ev, LS_CLS_LOCK);
    return SQLITE_OK;
}

uint32_t lockscope_conn_id(struct sqlite3 *db) {
    ls_conn *c = ls_conn_find_by_db(db);
    if (!c) return 0;
    uint32_t id = c->conn_no;
    ls_conn_unref(c);
    return id;
}
