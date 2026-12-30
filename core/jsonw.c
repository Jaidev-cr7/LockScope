/*
 * LockScope Allocation-Free JSONL Formatter (schema: lockscope.event/1).
 * Formats events into caller-supplied fixed stack/scratch buffers with
 * proper JSON string escaping and strict <= 4096 byte line lengths.
 */

#include "internal.h"

#include <string.h>

typedef struct ls_jbuf {
    char  *buf;
    size_t cap;
    size_t len;
} ls_jbuf;

static void jb_init(ls_jbuf *jb, char *buf, size_t cap) {
    jb->buf = buf;
    jb->cap = cap;
    jb->len = 0;
    if (cap > 0) buf[0] = '\0';
}

static void jb_raw(ls_jbuf *jb, const char *s, size_t n) {
    if (jb->len + 1 >= jb->cap) return;
    size_t avail = jb->cap - 1 - jb->len;
    if (n > avail) n = avail;
    memcpy(jb->buf + jb->len, s, n);
    jb->len += n;
    jb->buf[jb->len] = '\0';
}

static void jb_cstr(ls_jbuf *jb, const char *s) {
    jb_raw(jb, s, strlen(s));
}

static void jb_ch(ls_jbuf *jb, char c) {
    if (jb->len + 1 < jb->cap) {
        jb->buf[jb->len++] = c;
        jb->buf[jb->len] = '\0';
    }
}

static inline void jb_u64(ls_jbuf *jb, uint64_t v) {
    char tmp[24];
    char *p = tmp + sizeof(tmp);
    do {
        *--p = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v != 0);
    jb_raw(jb, p, (size_t)((tmp + sizeof(tmp)) - p));
}

static inline void jb_i64(ls_jbuf *jb, int64_t v) {
    if (v < 0) {
        jb_ch(jb, '-');
        /* Handle INT64_MIN safely via unsigned negation */
        uint64_t uv = (uint64_t)(-(v + 1)) + 1ULL;
        jb_u64(jb, uv);
    } else {
        jb_u64(jb, (uint64_t)v);
    }
}

static inline void jb_hex64(ls_jbuf *jb, uint64_t v) {
    static const char hex[] = "0123456789abcdef";
    char tmp[16];
    for (int i = 15; i >= 0; i--) {
        tmp[i] = hex[v & 0xFu];
        v >>= 4;
    }
    jb_raw(jb, tmp, 16);
}

static inline void jb_hex64_compact(ls_jbuf *jb, uint64_t v) {
    static const char hex[] = "0123456789abcdef";
    char tmp[16];
    char *p = tmp + sizeof(tmp);
    do {
        *--p = hex[v & 0xFu];
        v >>= 4;
    } while (v != 0);
    jb_raw(jb, p, (size_t)((tmp + sizeof(tmp)) - p));
}

static void jb_str(ls_jbuf *jb, const char *s) {
    static const char hex[] = "0123456789abcdef";
    jb_ch(jb, '"');
    if (s) {
        const unsigned char *p = (const unsigned char *)s;
        while (*p) {
            const unsigned char *start = p;
            while (*p && *p >= 0x20u && *p != '"' && *p != '\\') {
                p++;
            }
            if (p > start) {
                jb_raw(jb, (const char *)start, (size_t)(p - start));
            }
            if (!*p) break;
            unsigned char c = *p++;
            switch (c) {
                case '"':  jb_raw(jb, "\\\"", 2); break;
                case '\\': jb_raw(jb, "\\\\", 2); break;
                case '\b': jb_raw(jb, "\\b", 2);  break;
                case '\f': jb_raw(jb, "\\f", 2);  break;
                case '\n': jb_raw(jb, "\\n", 2);  break;
                case '\r': jb_raw(jb, "\\r", 2);  break;
                case '\t': jb_raw(jb, "\\t", 2);  break;
                default: {
                    char esc[6] = {'\\', 'u', '0', '0', hex[(c >> 4) & 0xFu], hex[c & 0xFu]};
                    jb_raw(jb, esc, 6);
                    break;
                }
            }
        }
    }
    jb_ch(jb, '"');
}

/* Fast key emitter for trusted compile-time ASCII JSON keys */
static inline void jb_key(ls_jbuf *jb, const char *k) {
    jb_raw(jb, ",\"", 2);
    jb_raw(jb, k, strlen(k));
    jb_raw(jb, "\":", 2);
}

static inline void jb_kv_str(ls_jbuf *jb, const char *k, const char *v) {
    jb_key(jb, k);
    jb_str(jb, v ? v : "");
}

static inline void jb_kv_u64(ls_jbuf *jb, const char *k, uint64_t v) {
    jb_key(jb, k);
    jb_u64(jb, v);
}

static inline void jb_kv_i64(ls_jbuf *jb, const char *k, int64_t v) {
    jb_key(jb, k);
    jb_i64(jb, v);
}

static inline void jb_kv_bool(ls_jbuf *jb, const char *k, int v) {
    jb_key(jb, k);
    if (v) {
        jb_raw(jb, "true", 4);
    } else {
        jb_raw(jb, "false", 5);
    }
}

static inline void jb_kv_hex64(ls_jbuf *jb, const char *k, uint64_t v) {
    jb_key(jb, k);
    jb_ch(jb, '"');
    jb_hex64(jb, v);
    jb_ch(jb, '"');
}

static const char *lvl_name(uint8_t lvl) {
    switch (lvl) {
        case LS_LOCK_NONE:      return "NONE";
        case LS_LOCK_SHARED:    return "SHARED";
        case LS_LOCK_RESERVED:  return "RESERVED";
        case LS_LOCK_PENDING:   return "PENDING";
        case LS_LOCK_EXCLUSIVE: return "EXCLUSIVE";
        default:                return "NONE";
    }
}

static const char *role_name(uint8_t role) {
    switch (role) {
        case LS_ROLE_MAIN_DB:       return "main_db";
        case LS_ROLE_WAL:           return "wal";
        case LS_ROLE_JOURNAL:       return "journal";
        case LS_ROLE_SUPER_JOURNAL: return "super_journal";
        case LS_ROLE_TEMP:          return "temp";
        default:                    return "other";
    }
}

static const char *ctx_name(uint8_t ctx) {
    switch (ctx) {
        case LS_CTX_E: return "E";
        case LS_CTX_S: return "S";
        case LS_CTX_M: return "M";
        default:       return "N";
    }
}

static const char *txn_name(uint16_t txn) {
    switch (txn) {
        case LS_TXN_NONE:  return "NONE";
        case LS_TXN_READ:  return "READ";
        case LS_TXN_WRITE: return "WRITE";
        default:           return "unk";
    }
}

static const char *event_type_name(uint16_t t) {
    switch (t) {
        case LS_EV_PROC_START:     return "proc_start";
        case LS_EV_PROC_END:       return "proc_end";
        case LS_EV_DROP_REPORT:    return "drop_report";
        case LS_EV_RECORDER_STATS: return "recorder_stats";
        case LS_EV_FORK:           return "fork";
        case LS_EV_DB_OPEN:        return "db_open";
        case LS_EV_FILE_OPEN:      return "file_open";
        case LS_EV_FILE_CLOSE:     return "file_close";
        case LS_EV_CONN_OPEN:      return "conn_open";
        case LS_EV_CONN_BIND:      return "conn_bind";
        case LS_EV_CONN_TAG:       return "conn_tag";
        case LS_EV_CONN_CLOSE:     return "conn_close";
        case LS_EV_LOCK:           return "lock";
        case LS_EV_UNLOCK:         return "unlock";
        case LS_EV_CHKRES:         return "chkres";
        case LS_EV_SHM_LOCK:       return "shm_lock";
        case LS_EV_SHM_MAP:        return "shm_map";
        case LS_EV_SHM_UNMAP:      return "shm_unmap";
        case LS_EV_WAL_PEEK:       return "wal_peek";
        case LS_EV_SLEEP:          return "sleep";
        case LS_EV_SYNC:           return "sync";
        case LS_EV_DELETE:         return "delete";
        case LS_EV_PRAGMA:         return "pragma";
        case LS_EV_FCNTL_BUSY:     return "fcntl_busyhandler";
        case LS_EV_FILE_STATS:     return "file_stats";
        case LS_EV_SQL_DEF:        return "sql_def";
        case LS_EV_STMT_START:     return "stmt_start";
        case LS_EV_STMT_END:       return "stmt_end";
        case LS_EV_TXN:            return "txn";
        case LS_EV_APP_ERROR:      return "app_error";
        case LS_EV_APP_NOTE:       return "app_note";
        default:                   return NULL;
    }
}

static void jb_envelope(ls_jbuf *jb, const char *tname, const char *proc_id,
                        uint64_t seq, uint64_t ts, uint64_t te, uint32_t tid) {
    if (te < ts) te = ts;
    jb_cstr(jb, "{\"v\":1,\"t\":");
    jb_str(jb, tname);
    jb_kv_str(jb, "p", proc_id);
    jb_kv_u64(jb, "seq", seq);
    jb_kv_u64(jb, "ts", ts);
    jb_kv_u64(jb, "te", te);
    if (tid > 0) {
        jb_kv_u64(jb, "tid", tid);
    }
}

static size_t jb_finish(ls_jbuf *jb) {
    jb_raw(jb, "}\n", 2);
    return jb->len;
}

size_t ls_json_format_event(char *buf, size_t cap, const ls_event *ev,
                            const char *proc_id) {
    const char *tname = event_type_name(ev->type);
    if (!tname) return 0;

    ls_jbuf jb;
    jb_init(&jb, buf, cap);
    jb_envelope(&jb, tname, proc_id, ev->seq, ev->t_start_ns, ev->t_end_ns, ev->tid);

    if (ev->flags & LS_F_RECOVERED) {
        jb_kv_bool(&jb, "recovered", 1);
    }
    if (ev->flags & LS_F_INHERITED) {
        jb_kv_bool(&jb, "inherited", 1);
    }

    switch (ev->type) {
    case LS_EV_FORK:
        jb_kv_u64(&jb, "child_pid", ev->a0);
        break;

    case LS_EV_DB_OPEN:
        jb_kv_u64(&jb, "db_no", ev->db_no);
        jb_key(&jb, "db_id");
        jb_ch(&jb, '"');
        jb_u64(&jb, ev->a2);
        jb_ch(&jb, ':');
        jb_u64(&jb, ev->a3);
        jb_ch(&jb, ':');
        jb_u64(&jb, ev->a1);
        jb_ch(&jb, '"');
        jb_kv_str(&jb, "path", ev->text);
        jb_kv_u64(&jb, "dev", ev->a0);
        jb_kv_u64(&jb, "ino", ev->a1);
        break;

    case LS_EV_FILE_OPEN:
        jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_u64(&jb, "db_no", ev->db_no);
        jb_kv_str(&jb, "role", role_name(ev->role));
        jb_kv_str(&jb, "path", ev->text);
        jb_kv_u64(&jb, "flags", ev->a0);
        jb_kv_i64(&jb, "rc", ev->rc);
        break;

    case LS_EV_FILE_CLOSE:
        jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_u64(&jb, "db_no", ev->db_no);
        jb_kv_str(&jb, "role", role_name(ev->role));
        jb_kv_i64(&jb, "rc", ev->rc);
        jb_cstr(&jb, ",\"implicit_release\":{\"lvl\":");
        jb_str(&jb, lvl_name(ev->lvl_before));
        jb_kv_u64(&jb, "shm_shared", ev->a0);
        jb_kv_u64(&jb, "shm_excl", ev->a1);
        jb_ch(&jb, '}');
        break;

    case LS_EV_CONN_OPEN:
        jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_u64(&jb, "tid_open", ev->a0);
        jb_key(&jb, "sqlite_handle");
        jb_raw(&jb, "\"0x", 3);
        jb_hex64_compact(&jb, ev->a1);
        jb_ch(&jb, '"');
        break;

    case LS_EV_CONN_BIND:
        jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_u64(&jb, "db_no", ev->db_no);
        jb_kv_str(&jb, "via", ev->text[0] ? ev->text : "file_pointer");
        if (ev->a0 > 1) {
            jb_kv_bool(&jb, "shared_cache", 1);
        }
        break;

    case LS_EV_CONN_TAG:
        jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_str(&jb, "tag", ev->text);
        break;

    case LS_EV_CONN_CLOSE:
        jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_u64(&jb, "open_ns", ev->a0);
        jb_kv_u64(&jb, "stmts_total", ev->a1);
        break;

    case LS_EV_LOCK:
        jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_u64(&jb, "db_no", ev->db_no);
        jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_str(&jb, "lvl_req", lvl_name(ev->lvl_req));
        jb_kv_str(&jb, "lvl_before", lvl_name(ev->lvl_before));
        jb_kv_i64(&jb, "rc", ev->rc);
        if (ev->a3 != 0 && (int32_t)ev->a3 != ev->rc) {
            jb_kv_i64(&jb, "rcx", (int64_t)(int32_t)ev->a3);
        }
        jb_kv_bool(&jb, "ok", ev->rc == 0);
        jb_kv_str(&jb, "ctx", ctx_name(ev->ctx_level));
        if (ev->stmt_no != 0) {
            jb_kv_u64(&jb, "stmt_no", ev->stmt_no);
        }
        if (ev->ctx_level == LS_CTX_M && ev->a1 != 0) {
            jb_cstr(&jb, ",\"stmts\":[");
            jb_u64(&jb, ev->stmt_no);
            jb_ch(&jb, ',');
            jb_u64(&jb, ev->a1);
            if (ev->a2 != 0) {
                jb_ch(&jb, ',');
                jb_u64(&jb, ev->a2);
            }
            jb_ch(&jb, ']');
        }
        jb_kv_u64(&jb, "active", ev->active_stmts);
        jb_kv_str(&jb, "txn", txn_name(ev->txn_state));
        if (ev->a0 != 0) {
            jb_kv_hex64(&jb, "sql_id", ev->a0);
        }
        if (ev->flags & LS_F_CONN_AMBIGUOUS) {
            jb_kv_bool(&jb, "conn_ambiguous", 1);
        }
        if (ev->flags & LS_F_CONN_CLOSING) {
            jb_kv_str(&jb, "conn_state", "closing");
        }
        break;

    case LS_EV_UNLOCK:
        jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_u64(&jb, "db_no", ev->db_no);
        jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_str(&jb, "lvl_to", lvl_name(ev->lvl_req));
        jb_kv_str(&jb, "lvl_before", lvl_name(ev->lvl_before));
        jb_kv_i64(&jb, "rc", ev->rc);
        jb_kv_str(&jb, "ctx", ctx_name(ev->ctx_level));
        if (ev->stmt_no != 0) {
            jb_kv_u64(&jb, "stmt_no", ev->stmt_no);
        }
        jb_kv_u64(&jb, "active", ev->active_stmts);
        jb_kv_str(&jb, "txn", txn_name(ev->txn_state));
        if (ev->flags & LS_F_CONN_AMBIGUOUS) {
            jb_kv_bool(&jb, "conn_ambiguous", 1);
        }
        if (ev->flags & LS_F_CONN_CLOSING) {
            jb_kv_str(&jb, "conn_state", "closing");
        }
        break;

    case LS_EV_CHKRES:
        jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_u64(&jb, "db_no", ev->db_no);
        jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_bool(&jb, "held", ev->a0 != 0);
        jb_kv_i64(&jb, "rc", ev->rc);
        break;

    case LS_EV_SHM_LOCK:
        jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_u64(&jb, "db_no", ev->db_no);
        jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_u64(&jb, "off", ev->shm_off);
        jb_kv_u64(&jb, "n", ev->shm_n);
        jb_cstr(&jb, ",\"fl\":[");
        {
            int first = 1;
            if (ev->shm_flags & SQLITE_SHM_LOCK) {
                jb_str(&jb, "LOCK");
                first = 0;
            }
            if (ev->shm_flags & SQLITE_SHM_UNLOCK) {
                if (!first) jb_ch(&jb, ',');
                jb_str(&jb, "UNLOCK");
                first = 0;
            }
            if (ev->shm_flags & SQLITE_SHM_SHARED) {
                if (!first) jb_ch(&jb, ',');
                jb_str(&jb, "SHARED");
                first = 0;
            }
            if (ev->shm_flags & SQLITE_SHM_EXCLUSIVE) {
                if (!first) jb_ch(&jb, ',');
                jb_str(&jb, "EXCLUSIVE");
            }
        }
        jb_ch(&jb, ']');
        jb_kv_i64(&jb, "rc", ev->rc);
        if (ev->a3 != 0 && (int32_t)ev->a3 != ev->rc) {
            jb_kv_i64(&jb, "rcx", (int64_t)(int32_t)ev->a3);
        }
        jb_kv_bool(&jb, "ok", ev->rc == 0);
        jb_kv_str(&jb, "ctx", ctx_name(ev->ctx_level));
        if (ev->stmt_no != 0) {
            jb_kv_u64(&jb, "stmt_no", ev->stmt_no);
        }
        jb_kv_u64(&jb, "active", ev->active_stmts);
        jb_kv_str(&jb, "txn", txn_name(ev->txn_state));
        jb_kv_u64(&jb, "shadow_shared", ev->a0);
        jb_kv_u64(&jb, "shadow_excl", ev->a1);
        if (ev->a2 != 0) {
            jb_kv_hex64(&jb, "sql_id", ev->a2);
        }
        if (ev->flags & LS_F_CONN_AMBIGUOUS) {
            jb_kv_bool(&jb, "conn_ambiguous", 1);
        }
        if (ev->flags & LS_F_CONN_CLOSING) {
            jb_kv_str(&jb, "conn_state", "closing");
        }
        break;

    case LS_EV_SHM_MAP:
        jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_u64(&jb, "region", ev->a0);
        jb_kv_u64(&jb, "sz", ev->a1);
        jb_kv_u64(&jb, "extend", ev->a2 ? 1 : 0);
        jb_kv_i64(&jb, "rc", ev->rc);
        break;

    case LS_EV_SHM_UNMAP:
        jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_u64(&jb, "delete", ev->a0 ? 1 : 0);
        jb_kv_i64(&jb, "rc", ev->rc);
        break;

    case LS_EV_WAL_PEEK: {
        uint32_t mx_frame = (uint32_t)(ev->a0 >> 32);
        uint32_t n_backfill = (uint32_t)(ev->a0 & 0xffffffffu);
        uint32_t n_backfill_att = (uint32_t)(ev->a1 >> 32);
        uint32_t i_change = (uint32_t)(ev->a1 & 0xffffffffu);
        uint32_t rm0 = (uint32_t)(ev->a2 >> 32);
        uint32_t rm1 = (uint32_t)(ev->a2 & 0xffffffffu);
        uint32_t rm2 = (uint32_t)(ev->a3 >> 32);
        uint32_t rm3 = (uint32_t)(ev->a3 & 0xffffffffu);
        uint32_t rm4 = ev->stmt_no;
        uint32_t pgsz = (ev->active_stmts == 1) ? 65536u : (uint32_t)ev->active_stmts;

        jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_u64(&jb, "mx_frame", mx_frame);
        jb_kv_u64(&jb, "n_backfill", n_backfill);
        jb_kv_u64(&jb, "n_backfill_attempted", n_backfill_att);
        jb_cstr(&jb, ",\"read_marks\":[");
        jb_u64(&jb, rm0); jb_ch(&jb, ',');
        jb_u64(&jb, rm1); jb_ch(&jb, ',');
        jb_u64(&jb, rm2); jb_ch(&jb, ',');
        jb_u64(&jb, rm3); jb_ch(&jb, ',');
        jb_u64(&jb, rm4);
        jb_ch(&jb, ']');
        jb_kv_u64(&jb, "i_change", i_change);
        if (pgsz > 0) {
            jb_kv_u64(&jb, "pgsz", pgsz);
        }
        jb_kv_bool(&jb, "torn", (ev->flags & LS_F_WAL_TORN) != 0);
        break;
    }

    case LS_EV_SLEEP:
        if (ev->conn_no != 0) jb_kv_u64(&jb, "conn_no", ev->conn_no);
        if (ev->file_no != 0) jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_u64(&jb, "us", ev->a0);
        break;

    case LS_EV_SYNC:
        jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_str(&jb, "role", role_name(ev->role));
        jb_kv_u64(&jb, "flags", ev->a0);
        jb_kv_i64(&jb, "rc", ev->rc);
        break;

    case LS_EV_DELETE:
        jb_kv_str(&jb, "path", ev->text);
        jb_kv_str(&jb, "role", role_name(ev->role));
        jb_kv_u64(&jb, "sync_dir", ev->a0 ? 1 : 0);
        jb_kv_i64(&jb, "rc", ev->rc);
        break;

    case LS_EV_PRAGMA: {
        const char *name = ev->text;
        size_t nlen = (size_t)ev->a0;
        const char *arg = "";
        if (nlen + 1 < LS_EVENT_TEXT_MAX) {
            arg = ev->text + nlen + 1;
        }
        jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_str(&jb, "name", name);
        jb_kv_str(&jb, "arg", arg);
        jb_kv_i64(&jb, "rc", ev->rc);
        break;
    }

    case LS_EV_FCNTL_BUSY:
        jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_u64(&jb, "conn_no", ev->conn_no);
        break;

    case LS_EV_FILE_STATS:
        jb_kv_u64(&jb, "file_no", ev->file_no);
        jb_kv_u64(&jb, "reads", ev->a0);
        jb_kv_u64(&jb, "writes", ev->a1);
        jb_kv_u64(&jb, "bytes_r", ev->a2);
        jb_kv_u64(&jb, "bytes_w", ev->a3);
        break;

    case LS_EV_SQL_DEF:
        jb_kv_hex64(&jb, "sql_id", ev->a0);
        jb_kv_u64(&jb, "len", ev->a1);
        jb_kv_bool(&jb, "truncated", (ev->flags & LS_F_SQL_TRUNC) != 0);
        jb_kv_str(&jb, "text", ev->text);
        break;

    case LS_EV_STMT_START:
        jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_u64(&jb, "stmt_no", ev->stmt_no);
        jb_kv_hex64(&jb, "sql_id", ev->a0);
        jb_kv_bool(&jb, "autocommit", (ev->flags & LS_F_AUTOCOMMIT) != 0);
        jb_kv_str(&jb, "txn", txn_name(ev->txn_state));
        jb_kv_u64(&jb, "active_after", ev->active_stmts);
        break;

    case LS_EV_STMT_END:
        jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_u64(&jb, "stmt_no", ev->stmt_no);
        jb_kv_u64(&jb, "dur_ns", ev->a0);
        jb_kv_str(&jb, "txn", txn_name(ev->txn_state));
        jb_kv_u64(&jb, "active_after", ev->active_stmts);
        break;

    case LS_EV_TXN:
        jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_str(&jb, "from", txn_name((uint16_t)ev->a0));
        jb_kv_str(&jb, "to", txn_name((uint16_t)ev->a1));
        break;

    case LS_EV_APP_ERROR:
        if (ev->conn_no != 0) jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_i64(&jb, "rc", ev->rc);
        if (ev->a3 != 0 && (int32_t)ev->a3 != ev->rc) {
            jb_kv_i64(&jb, "rcx", (int64_t)(int32_t)ev->a3);
        }
        if (ev->text[0] != '\0') {
            jb_kv_str(&jb, "msg", ev->text);
        }
        break;

    case LS_EV_APP_NOTE:
        if (ev->conn_no != 0) jb_kv_u64(&jb, "conn_no", ev->conn_no);
        jb_kv_str(&jb, "text", ev->text);
        break;

    default:
        break;
    }

    return jb_finish(&jb);
}

size_t ls_json_format_proc_start(char *buf, size_t cap,
                                 const char *proc_id, uint64_t seq,
                                 uint64_t mono_ns, uint64_t real_ns,
                                 uint32_t tid, const char *boot_id,
                                 uint32_t pid, uint32_t ppid,
                                 uint64_t start_ticks, const char *pidns,
                                 const char *exe, const char *argv0,
                                 const char *sqlite_ver, const char *base_vfs,
                                 uint32_t ring_cells, uint32_t flush_ms,
                                 const char *mode, const char *inherited_from) {
    ls_jbuf jb;
    jb_init(&jb, buf, cap);
    jb_envelope(&jb, "proc_start", proc_id, seq, mono_ns, mono_ns, tid);
    jb_kv_str(&jb, "boot_id", boot_id);
    jb_kv_u64(&jb, "pid", pid);
    jb_kv_u64(&jb, "ppid", ppid);
    jb_kv_u64(&jb, "start_ticks", start_ticks);
    jb_kv_str(&jb, "pidns", pidns);
    jb_kv_str(&jb, "exe", exe);
    jb_kv_str(&jb, "argv0", argv0);
    jb_kv_u64(&jb, "mono_ns", mono_ns);
    jb_kv_u64(&jb, "real_ns", real_ns);
    jb_kv_str(&jb, "ver", LOCKSCOPE_VERSION);
    jb_kv_str(&jb, "sqlite_ver", sqlite_ver);
    jb_kv_str(&jb, "base_vfs", base_vfs);
    jb_cstr(&jb, ",\"features\":[\"trace_v2\",\"txn_state\"");
    if (g_ls_cfg.wal_peek) jb_cstr(&jb, ",\"wal_peek\"");
    if (g_ls_cfg.ring_file) jb_cstr(&jb, ",\"ring_file\"");
    jb_ch(&jb, ']');
    jb_kv_u64(&jb, "ring_cells", ring_cells);
    jb_kv_u64(&jb, "flush_ms", flush_ms);
    jb_kv_str(&jb, "mode", mode);
    if (inherited_from && inherited_from[0]) {
        jb_kv_str(&jb, "inherited_from", inherited_from);
    }
    jb_cstr(&jb, ",\"notes\":[]");
    return jb_finish(&jb);
}

size_t ls_json_format_proc_end(char *buf, size_t cap,
                               const char *proc_id, uint64_t seq,
                               uint64_t mono_ns, uint32_t tid,
                               const char *reason, const ls_stats *st) {
    ls_jbuf jb;
    jb_init(&jb, buf, cap);
    jb_envelope(&jb, "proc_end", proc_id, seq, mono_ns, mono_ns, tid);
    jb_kv_str(&jb, "reason", reason ? reason : "exit");
    jb_kv_u64(&jb, "events_emitted", st->events_emitted);
    jb_kv_u64(&jb, "events_dropped", st->events_dropped);
    jb_cstr(&jb, ",\"dropped_by_class\":{\"LOCK\":");
    jb_u64(&jb, st->dropped_lock);
    jb_cstr(&jb, ",\"CTX\":");
    jb_u64(&jb, st->dropped_ctx);
    jb_cstr(&jb, ",\"INFO\":");
    jb_u64(&jb, st->dropped_info);
    jb_ch(&jb, '}');
    jb_kv_u64(&jb, "flushes", st->flushes);
    jb_kv_u64(&jb, "max_ring_fill", st->max_ring_fill);
    return jb_finish(&jb);
}

size_t ls_json_format_drop_report(char *buf, size_t cap,
                                  const char *proc_id, uint64_t seq,
                                  uint64_t mono_ns, uint32_t tid,
                                  uint64_t first_seq, uint64_t last_seq,
                                  uint64_t drop_lock, uint64_t drop_ctx,
                                  uint64_t drop_info, uint64_t since_ns) {
    ls_jbuf jb;
    jb_init(&jb, buf, cap);
    jb_envelope(&jb, "drop_report", proc_id, seq, mono_ns, mono_ns, tid);
    jb_kv_u64(&jb, "first_seq", first_seq);
    jb_kv_u64(&jb, "last_seq", last_seq);
    jb_cstr(&jb, ",\"counts\":{\"LOCK\":");
    jb_u64(&jb, drop_lock);
    jb_cstr(&jb, ",\"CTX\":");
    jb_u64(&jb, drop_ctx);
    jb_cstr(&jb, ",\"INFO\":");
    jb_u64(&jb, drop_info);
    jb_ch(&jb, '}');
    jb_kv_u64(&jb, "since_ns", since_ns);
    return jb_finish(&jb);
}

size_t ls_json_format_recorder_stats(char *buf, size_t cap,
                                     const char *proc_id, uint64_t seq,
                                     uint64_t mono_ns, uint32_t tid,
                                     uint32_t ring_fill, uint64_t enq,
                                     uint64_t deq, uint64_t dropped,
                                     uint64_t flush_us_max) {
    ls_jbuf jb;
    jb_init(&jb, buf, cap);
    jb_envelope(&jb, "recorder_stats", proc_id, seq, mono_ns, mono_ns, tid);
    jb_kv_u64(&jb, "ring_fill", ring_fill);
    jb_kv_u64(&jb, "enq", enq);
    jb_kv_u64(&jb, "deq", deq);
    jb_kv_u64(&jb, "dropped", dropped);
    jb_kv_u64(&jb, "flush_us_max", flush_us_max);
    return jb_finish(&jb);
}
