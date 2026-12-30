/*
 * LockScope Lock-Free Event Recorder, Vyukov MPSC Ring, and Flusher Thread.
 * Implements T1-04 and T1-06.
 */

#include "internal.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ============================================================================
 * FNV-1a and self-contained SHA-1 (no OpenSSL dependency)
 * ============================================================================ */

uint64_t ls_fnv1a_64(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static inline uint32_t rol32(uint32_t v, unsigned n) {
    return (v << n) | (v >> (32u - n));
}

static void sha1_block(uint32_t state[5], const uint8_t block[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 80; i++) {
        w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        uint32_t temp = rol32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rol32(b, 30);
        b = a;
        a = temp;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

void ls_sha1_hex(const void *data, size_t len, char out_hex[41]) {
    uint32_t state[5] = {
        0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u
    };
    const uint8_t *p = (const uint8_t *)data;
    size_t rem = len;
    while (rem >= 64) {
        sha1_block(state, p);
        p += 64;
        rem -= 64;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    if (rem > 0) memcpy(tail, p, rem);
    tail[rem] = 0x80u;
    size_t total_blocks = (rem + 9 <= 64) ? 1 : 2;
    uint64_t bitlen = (uint64_t)len * 8ULL;
    size_t len_off = total_blocks * 64 - 8;
    for (int i = 0; i < 8; i++) {
        tail[len_off + (size_t)i] = (uint8_t)(bitlen >> (56 - i * 8));
    }
    sha1_block(state, tail);
    if (total_blocks == 2) sha1_block(state, tail + 64);

    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 5; i++) {
        for (int j = 7; j >= 0; j--) {
            out_hex[i * 8 + (7 - j)] = hex[(state[i] >> (j * 4)) & 0xFu];
        }
    }
    out_hex[40] = '\0';
}

/* ============================================================================
 * Vyukov Bounded MPSC Ring Buffer
 * ============================================================================ */

static uint32_t normalize_ring_cells(uint32_t n) {
    if (n < LS_MIN_RING_CELLS) n = LS_MIN_RING_CELLS;
    if (n > LS_MAX_RING_CELLS) n = LS_MAX_RING_CELLS;
    /* Round up to power of 2 */
    uint32_t p = 1;
    while (p < n && p < LS_MAX_RING_CELLS) p <<= 1;
    return p;
}

int ls_ring_init(ls_ring *r, uint32_t cell_count, const char *file_path,
                 const char *proc_id, uint64_t boot_mono_ns, uint64_t pid) {
    memset(r, 0, sizeof(*r));
    cell_count = normalize_ring_cells(cell_count);
    size_t sz = sizeof(ls_ring_hdr) + (size_t)cell_count * sizeof(ls_cell);

    int mapped = -1;
    if (file_path && file_path[0]) {
        mapped = ls_ring_map_file(file_path, sz, &r->map);
    }
    if (mapped != 0) {
        if (ls_ring_map_anon(sz, &r->map) != 0) {
            return -1;
        }
    }

    r->hdr = (ls_ring_hdr *)r->map.addr;
    r->cells = (ls_cell *)((char *)r->map.addr + sizeof(ls_ring_hdr));
    r->cell_count = cell_count;
    r->mask = cell_count - 1u;

    memset(r->hdr, 0, sizeof(ls_ring_hdr));
    r->hdr->magic = LOCKSCOPE_RING_MAGIC;
    r->hdr->version = LOCKSCOPE_SCHEMA_VERSION;
    r->hdr->cell_count = cell_count;
    r->hdr->cell_size = (uint32_t)sizeof(ls_cell);
    atomic_init(&r->hdr->flushed_upto, 0);
    if (proc_id) {
        snprintf(r->hdr->proc_id, sizeof(r->hdr->proc_id), "%s", proc_id);
    }
    r->hdr->boot_mono_ns = boot_mono_ns;
    r->hdr->pid = pid;
    r->hdr->reserved = 0;

    for (uint32_t i = 0; i < cell_count; i++) {
        atomic_init(&r->cells[i].turn, (uint64_t)i);
    }
    atomic_init(&r->enq_pos, 0);
    atomic_init(&r->deq_pos, 0);
    atomic_init(&r->max_fill, 0);
    return 0;
}

void ls_ring_destroy(ls_ring *r, int unlink_file) {
    if (!r) return;
    ls_ring_unmap(&r->map, unlink_file);
    r->hdr = NULL;
    r->cells = NULL;
}

int ls_ring_enqueue(ls_ring *r, const ls_event *ev) {
    uint64_t ticket = atomic_load_explicit(&r->enq_pos, memory_order_relaxed);
    for (;;) {
        ls_cell *c = &r->cells[ticket & r->mask];
        uint64_t turn = atomic_load_explicit(&c->turn, memory_order_acquire);
        int64_t dif = (int64_t)(turn - ticket);
        if (dif == 0) {
            if (atomic_compare_exchange_weak_explicit(
                    &r->enq_pos, &ticket, ticket + 1,
                    memory_order_relaxed, memory_order_relaxed)) {
                c->ev = *ev;
                atomic_store_explicit(&c->turn, ticket + 1, memory_order_release);
                if ((ticket & 15u) == 0) {
                    uint64_t deq = atomic_load_explicit(&r->deq_pos, memory_order_relaxed);
                    uint32_t fill = (ticket + 1 >= deq) ? (uint32_t)(ticket + 1 - deq) : 0;
                    uint32_t prev_max = atomic_load_explicit(&r->max_fill, memory_order_relaxed);
                    if (fill > prev_max) {
                        atomic_compare_exchange_weak_explicit(
                            &r->max_fill, &prev_max, fill,
                            memory_order_relaxed, memory_order_relaxed);
                    }
                }
                return 1;
            }
        } else if (dif < 0) {
            return 0; /* Full */
        } else {
            ticket = atomic_load_explicit(&r->enq_pos, memory_order_relaxed);
        }
    }
}

int ls_ring_dequeue(ls_ring *r, ls_event *out) {
    uint64_t pos = atomic_load_explicit(&r->deq_pos, memory_order_relaxed);
    ls_cell *c = &r->cells[pos & r->mask];
    uint64_t turn = atomic_load_explicit(&c->turn, memory_order_acquire);
    int64_t dif = (int64_t)(turn - (pos + 1));
    if (dif == 0) {
        *out = c->ev;
        atomic_store_explicit(&c->turn, pos + r->cell_count, memory_order_release);
        atomic_store_explicit(&r->deq_pos, pos + 1, memory_order_relaxed);
        return 1;
    }
    return 0;
}

uint32_t ls_ring_fill(const ls_ring *r) {
    uint64_t enq = atomic_load_explicit(&r->enq_pos, memory_order_relaxed);
    uint64_t deq = atomic_load_explicit(&r->deq_pos, memory_order_relaxed);
    return (enq >= deq) ? (uint32_t)(enq - deq) : 0;
}

/* ============================================================================
 * Global Process Recorder
 * ============================================================================ */

typedef struct ls_recorder_state {
    _Atomic int      active;       /* 1 = running, 0 = stopped */
    _Atomic int      stop_req;
    _Atomic int      flush_req;
    ls_mutex_t       init_mu;
    ls_thread_t      flusher;
    int              flusher_started;
    int              atfork_registered;
    int              atexit_registered;
    ls_fd_t          jsonl_fd;
    char             proc_id[16];
    char             run_dir[PATH_MAX];
    char             base_vfs[128];
    uint32_t         pid;
    ls_ring          ring;

    _Alignas(64) _Atomic uint64_t seq;
    _Alignas(64) _Atomic uint64_t events_dropped;
    _Atomic uint64_t dropped_cls[3];
    _Atomic uint64_t drop_first_seq;
    _Atomic uint64_t drop_last_seq;
    _Alignas(64) _Atomic uint64_t flushes;
} ls_recorder_state;

static ls_recorder_state g_rec = {
    .active = 0,
    .stop_req = 0,
    .flush_req = 0,
    .init_mu = LS_MUTEX_INITIALIZER,
    .flusher_started = 0,
    .atfork_registered = 0,
    .atexit_registered = 0,
    .jsonl_fd = LS_INVALID_FD,
};

#define FLUSH_BUF_SIZE (256u * 1024u)

static uint32_t drain_batch(char *out_buf, size_t out_cap,
                            uint64_t *last_drop_lock, uint64_t *last_drop_ctx,
                            uint64_t *last_drop_info, uint64_t *last_drop_ts,
                            uint64_t *max_flush_us) {
    uint64_t t0 = ls_mono_ns();
    size_t used = 0;
    uint32_t drained = 0;
    ls_event ev;

    while (drained < 4096 && ls_ring_dequeue(&g_rec.ring, &ev)) {
        if (used + 4200 > out_cap) {
            ls_write_all(g_rec.jsonl_fd, out_buf, used);
            used = 0;
        }
        size_t n = ls_json_format_event(out_buf + used, out_cap - used,
                                        &ev, g_rec.proc_id);
        used += n;
        drained++;
    }

    /* Check if any new drops occurred and emit drop_report */
    uint64_t dl = atomic_load_explicit(&g_rec.dropped_cls[LS_CLS_LOCK], memory_order_relaxed);
    uint64_t dc = atomic_load_explicit(&g_rec.dropped_cls[LS_CLS_CTX], memory_order_relaxed);
    uint64_t di = atomic_load_explicit(&g_rec.dropped_cls[LS_CLS_INFO], memory_order_relaxed);
    if (dl > *last_drop_lock || dc > *last_drop_ctx || di > *last_drop_info) {
        if (used + 512 > out_cap) {
            ls_write_all(g_rec.jsonl_fd, out_buf, used);
            used = 0;
        }
        uint64_t now = ls_mono_ns();
        uint64_t fseq = atomic_exchange_explicit(&g_rec.drop_first_seq, 0, memory_order_relaxed);
        uint64_t lseq = atomic_load_explicit(&g_rec.drop_last_seq, memory_order_relaxed);
        uint64_t seq = atomic_fetch_add_explicit(&g_rec.seq, 1, memory_order_relaxed);
        size_t n = ls_json_format_drop_report(
            out_buf + used, out_cap - used, g_rec.proc_id, seq, now, ls_get_tid(),
            fseq, lseq, dl - *last_drop_lock, dc - *last_drop_ctx,
            di - *last_drop_info, *last_drop_ts);
        used += n;
        *last_drop_lock = dl;
        *last_drop_ctx = dc;
        *last_drop_info = di;
        *last_drop_ts = now;
    }

    if (used > 0) {
        ls_write_all(g_rec.jsonl_fd, out_buf, used);
        atomic_fetch_add_explicit(&g_rec.flushes, 1, memory_order_relaxed);
    }

    if (g_rec.ring.hdr) {
        uint64_t deq = atomic_load_explicit(&g_rec.ring.deq_pos, memory_order_relaxed);
        atomic_store_explicit(&g_rec.ring.hdr->flushed_upto, deq, memory_order_release);
    }

    uint64_t dt_us = (ls_mono_ns() - t0) / 1000ULL;
    if (dt_us > *max_flush_us) *max_flush_us = dt_us;
    return drained;
}

static void *flusher_main(void *arg) {
    (void)arg;
    char *buf = (char *)malloc(FLUSH_BUF_SIZE);
    if (!buf) return NULL;

    uint64_t last_dl = 0, last_dc = 0, last_di = 0;
    uint64_t last_drop_ts = ls_mono_ns();
    uint64_t last_stats_ts = last_drop_ts;
    uint64_t max_flush_us = 0;

    while (!atomic_load_explicit(&g_rec.stop_req, memory_order_acquire)) {
        uint32_t drained = drain_batch(buf, FLUSH_BUF_SIZE, &last_dl, &last_dc,
                                       &last_di, &last_drop_ts, &max_flush_us);

        /* Emit 1 Hz recorder_stats */
        uint64_t now = ls_mono_ns();
        if (now - last_stats_ts >= 1000000000ULL && !g_ls_cfg.lock_only) {
            uint64_t seq = atomic_fetch_add_explicit(&g_rec.seq, 1, memory_order_relaxed);
            uint32_t fill = ls_ring_fill(&g_rec.ring);
            uint64_t enq = atomic_load_explicit(&g_rec.ring.enq_pos, memory_order_relaxed);
            uint64_t deq = atomic_load_explicit(&g_rec.ring.deq_pos, memory_order_relaxed);
            uint64_t drp = atomic_load_explicit(&g_rec.events_dropped, memory_order_relaxed);
            char sbuf[512];
            size_t n = ls_json_format_recorder_stats(
                sbuf, sizeof(sbuf), g_rec.proc_id, seq, now, ls_get_tid(),
                fill, enq, deq, drp, max_flush_us);
            ls_write_all(g_rec.jsonl_fd, sbuf, n);
            max_flush_us = 0;
            last_stats_ts = now;
        }

        if (atomic_exchange_explicit(&g_rec.flush_req, 0, memory_order_acq_rel)) {
            continue;
        }

        /* Adaptive drain: if we hit the batch cap or backlog remains, keep draining immediately */
        if (drained >= 4096 || ls_ring_fill(&g_rec.ring) >= 1024) {
            continue;
        }

        uint32_t ms = g_ls_cfg.flush_ms ? g_ls_cfg.flush_ms : 5;
        ls_sleep_ms(ms);
    }

    /* Final drain before exiting */
    for (int i = 0; i < 64; i++) {
        uint64_t before = atomic_load_explicit(&g_rec.ring.deq_pos, memory_order_relaxed);
        drain_batch(buf, FLUSH_BUF_SIZE, &last_dl, &last_dc, &last_di,
                    &last_drop_ts, &max_flush_us);
        uint64_t after = atomic_load_explicit(&g_rec.ring.deq_pos, memory_order_relaxed);
        if (after == before) break;
    }

    free(buf);
    return NULL;
}

static void atexit_handler(void) {
    ls_recorder_shutdown("exit");
}

static void atfork_child_handler(void) {
    ls_reset_tid_cache(); /* Force fresh TID in child */
    if (!atomic_load_explicit(&g_rec.active, memory_order_acquire)) {
        return;
    }
    char parent_proc_id[16];
    snprintf(parent_proc_id, sizeof(parent_proc_id), "%s", g_rec.proc_id);
    char saved_base_vfs[128];
    snprintf(saved_base_vfs, sizeof(saved_base_vfs), "%s", g_rec.base_vfs);

    /* Detach from parent's ring & fd without unlinking parent's files or joining dead thread */
    ls_ring_destroy(&g_rec.ring, 0);
    if (g_rec.jsonl_fd != LS_INVALID_FD) {
        ls_close_fd(g_rec.jsonl_fd);
        g_rec.jsonl_fd = LS_INVALID_FD;
    }
    g_rec.flusher_started = 0;
    atomic_store_explicit(&g_rec.active, 0, memory_order_release);
    atomic_store_explicit(&g_rec.stop_req, 0, memory_order_release);
    ls_mutex_init(&g_rec.init_mu);

    ls_vfs_reset_after_fork();
    ls_correlate_reset_after_fork();

    /* Re-initialize fresh recorder for child process */
    ls_recorder_init(saved_base_vfs, parent_proc_id);
}

int ls_recorder_init(const char *base_vfs_name, const char *inherited_from) {
    if (g_ls_cfg.mode != LS_MODE_RECORD) return 0;

    ls_mutex_lock(&g_rec.init_mu);
    if (atomic_load_explicit(&g_rec.active, memory_order_acquire)) {
        ls_mutex_unlock(&g_rec.init_mu);
        return 0;
    }

    ls_proc_identity ident;
    ls_get_proc_identity(&ident);

    uint32_t pid = ls_get_pid();
    uint32_t ppid = ls_get_ppid();

    char id_input[256];
    int id_len = snprintf(id_input, sizeof(id_input), "%s|%u|%" PRIu64,
                          ident.boot_id, pid, ident.start_ticks);
    size_t id_use = (id_len < 0) ? 0
                  : ((size_t)id_len >= sizeof(id_input) ? sizeof(id_input) - 1 : (size_t)id_len);
    char sha_hex[41];
    ls_sha1_hex(id_input, id_use, sha_hex);
    memcpy(g_rec.proc_id, sha_hex, 12);
    g_rec.proc_id[12] = '\0';
    g_rec.pid = pid;

    snprintf(g_rec.base_vfs, sizeof(g_rec.base_vfs), "%s",
             (base_vfs_name && base_vfs_name[0]) ? base_vfs_name : LS_DEFAULT_BASE_VFS);

    /* Determine run directory (sanitize run_id against path traversal) */
    char run_id[128];
    if (g_ls_cfg.run_id[0]) {
        size_t j = 0;
        for (size_t i = 0; g_ls_cfg.run_id[i] && j + 1 < sizeof(run_id); i++) {
            unsigned char ch = (unsigned char)g_ls_cfg.run_id[i];
            if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
                (ch == '.' && j > 0 && run_id[j - 1] != '.')) {
                run_id[j++] = (char)ch;
            } else {
                run_id[j++] = '_';
            }
        }
        run_id[j] = '\0';
        if (j == 0) {
            snprintf(run_id, sizeof(run_id), "run");
        }
    } else {
        char stamp[20];
        ls_format_utc_stamp(stamp);
        snprintf(run_id, sizeof(run_id), "%s-%.4s", stamp, g_rec.proc_id);
    }
    const char *base_dir = g_ls_cfg.dir[0] ? g_ls_cfg.dir : "./lockscope-traces";
    if ((size_t)snprintf(g_rec.run_dir, sizeof(g_rec.run_dir), "%.*s%c%s",
                         (int)(sizeof(g_rec.run_dir) - sizeof(run_id) - 2),
                         base_dir, LS_PATH_SEP, run_id) >= sizeof(g_rec.run_dir)) {
        ls_mutex_unlock(&g_rec.init_mu);
        return -1;
    }
    if (ls_mkdir_p(g_rec.run_dir) != 0) {
        ls_mutex_unlock(&g_rec.init_mu);
        return -1;
    }

    char jsonl_path[PATH_MAX];
    char ring_path[PATH_MAX];
    if ((size_t)snprintf(jsonl_path, sizeof(jsonl_path), "%.*s%cproc-%s.jsonl",
                         (int)(sizeof(jsonl_path) - 40),
                         g_rec.run_dir, LS_PATH_SEP, g_rec.proc_id) >= sizeof(jsonl_path)) {
        ls_mutex_unlock(&g_rec.init_mu);
        return -1;
    }
    if (g_ls_cfg.ring_file) {
        if ((size_t)snprintf(ring_path, sizeof(ring_path), "%.*s%cproc-%s.ring",
                             (int)(sizeof(ring_path) - 40),
                             g_rec.run_dir, LS_PATH_SEP, g_rec.proc_id) >= sizeof(ring_path)) {
            ls_mutex_unlock(&g_rec.init_mu);
            return -1;
        }
    } else {
        ring_path[0] = '\0';
    }

    g_rec.jsonl_fd = ls_open_append(jsonl_path);
    if (g_rec.jsonl_fd == LS_INVALID_FD) {
        ls_mutex_unlock(&g_rec.init_mu);
        return -1;
    }

    uint64_t mono_ns = ls_mono_ns();
    uint64_t real_ns = ls_real_ns();

    if (ls_ring_init(&g_rec.ring, g_ls_cfg.ring_cells, ring_path,
                     g_rec.proc_id, mono_ns, pid) != 0) {
        ls_close_fd(g_rec.jsonl_fd);
        g_rec.jsonl_fd = LS_INVALID_FD;
        ls_mutex_unlock(&g_rec.init_mu);
        return -1;
    }

    atomic_store_explicit(&g_rec.seq, 1, memory_order_relaxed); /* seq 0 is proc_start */
    atomic_store_explicit(&g_rec.events_dropped, 0, memory_order_relaxed);
    atomic_store_explicit(&g_rec.dropped_cls[0], 0, memory_order_relaxed);
    atomic_store_explicit(&g_rec.dropped_cls[1], 0, memory_order_relaxed);
    atomic_store_explicit(&g_rec.dropped_cls[2], 0, memory_order_relaxed);
    atomic_store_explicit(&g_rec.drop_first_seq, 0, memory_order_relaxed);
    atomic_store_explicit(&g_rec.drop_last_seq, 0, memory_order_relaxed);
    atomic_store_explicit(&g_rec.flushes, 0, memory_order_relaxed);
    atomic_store_explicit(&g_rec.stop_req, 0, memory_order_release);
    atomic_store_explicit(&g_rec.flush_req, 0, memory_order_release);

    const char *sq_ver = "unknown";
#ifdef LOCKSCOPE_STATIC
    sq_ver = sqlite3_libversion();
#else
    if (sqlite3_api && sqlite3_api->libversion) {
        sq_ver = sqlite3_libversion();
    }
#endif

    char start_line[8192];
    size_t slen = ls_json_format_proc_start(
        start_line, sizeof(start_line), g_rec.proc_id, 0, mono_ns, real_ns,
        ls_get_tid(), ident.boot_id, pid, ppid, ident.start_ticks,
        ident.pidns, ident.exe, ident.argv0,
        sq_ver, g_rec.base_vfs, g_rec.ring.cell_count, g_ls_cfg.flush_ms,
        "record", inherited_from);
    ls_write_all(g_rec.jsonl_fd, start_line, slen);

    if (!g_rec.atfork_registered) {
        ls_atfork_register(atfork_child_handler);
        g_rec.atfork_registered = 1;
    }
    if (!g_rec.atexit_registered) {
        ls_atexit_register(atexit_handler);
        g_rec.atexit_registered = 1;
    }

    atomic_store_explicit(&g_rec.active, 1, memory_order_release);
    if (ls_thread_create(&g_rec.flusher, flusher_main, NULL) == 0) {
        g_rec.flusher_started = 1;
    }

    ls_mutex_unlock(&g_rec.init_mu);
    return 0;
}

void ls_recorder_emit(ls_event *ev, ls_ev_class cls) {
    if (!atomic_load_explicit(&g_rec.active, memory_order_acquire)) return;

    /* Assign sequence number BEFORE enqueue so drops leave detectable gaps */
    uint64_t seq = atomic_fetch_add_explicit(&g_rec.seq, 1, memory_order_relaxed);
    ev->seq = seq;

    /* 75% occupancy back-pressure: drop INFO class first */
    if (cls == LS_CLS_INFO) {
        uint32_t fill = ls_ring_fill(&g_rec.ring);
        if ((uint64_t)fill * 4ULL >= (uint64_t)g_rec.ring.cell_count * 3ULL) {
            goto dropped;
        }
    }

    if (ls_ring_enqueue(&g_rec.ring, ev)) {
        return;
    }

dropped:
    atomic_fetch_add_explicit(&g_rec.events_dropped, 1, memory_order_relaxed);
    if (cls <= LS_CLS_INFO) {
        atomic_fetch_add_explicit(&g_rec.dropped_cls[cls], 1, memory_order_relaxed);
    }
    uint64_t zero = 0;
    atomic_compare_exchange_strong_explicit(
        &g_rec.drop_first_seq, &zero, seq,
        memory_order_relaxed, memory_order_relaxed);
    atomic_store_explicit(&g_rec.drop_last_seq, seq, memory_order_relaxed);
}

void ls_recorder_flush(void) {
    if (!atomic_load_explicit(&g_rec.active, memory_order_acquire)) return;
    atomic_store_explicit(&g_rec.flush_req, 1, memory_order_release);
    /* Wait briefly for flusher to drain current enq_pos */
    uint64_t target = atomic_load_explicit(&g_rec.ring.enq_pos, memory_order_acquire);
    for (int i = 0; i < 200; i++) {
        uint64_t deq = atomic_load_explicit(&g_rec.ring.deq_pos, memory_order_acquire);
        if (deq >= target) break;
        ls_sleep_ms(1);
    }
}

void ls_recorder_get_stats(ls_stats *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->events_emitted = (g_rec.ring.cell_count > 0)
        ? (1ULL + atomic_load_explicit(&g_rec.ring.enq_pos, memory_order_relaxed))
        : 0ULL;
    out->events_dropped = atomic_load_explicit(&g_rec.events_dropped, memory_order_relaxed);
    out->dropped_lock   = atomic_load_explicit(&g_rec.dropped_cls[LS_CLS_LOCK], memory_order_relaxed);
    out->dropped_ctx    = atomic_load_explicit(&g_rec.dropped_cls[LS_CLS_CTX], memory_order_relaxed);
    out->dropped_info   = atomic_load_explicit(&g_rec.dropped_cls[LS_CLS_INFO], memory_order_relaxed);
    out->flushes        = atomic_load_explicit(&g_rec.flushes, memory_order_relaxed);
    out->max_ring_fill  = atomic_load_explicit(&g_rec.ring.max_fill, memory_order_relaxed);
    out->ring_cells     = g_rec.ring.cell_count;
}

void ls_recorder_shutdown(const char *reason) {
    ls_mutex_lock(&g_rec.init_mu);
    if (!atomic_load_explicit(&g_rec.active, memory_order_acquire)) {
        ls_mutex_unlock(&g_rec.init_mu);
        return;
    }

    atomic_store_explicit(&g_rec.active, 0, memory_order_release);
    atomic_store_explicit(&g_rec.stop_req, 1, memory_order_release);

    if (g_rec.flusher_started) {
        ls_thread_join(g_rec.flusher);
        g_rec.flusher_started = 0;
    }

    /* Write proc_end */
    ls_stats st;
    ls_recorder_get_stats(&st);
    uint64_t seq = atomic_fetch_add_explicit(&g_rec.seq, 1, memory_order_relaxed);
    char end_line[1024];
    size_t elen = ls_json_format_proc_end(
        end_line, sizeof(end_line), g_rec.proc_id, seq, ls_mono_ns(),
        ls_get_tid(), reason ? reason : "shutdown", &st);
    if (g_rec.jsonl_fd != LS_INVALID_FD) {
        ls_write_all(g_rec.jsonl_fd, end_line, elen);
        ls_fsync_fd(g_rec.jsonl_fd);
        ls_close_fd(g_rec.jsonl_fd);
        g_rec.jsonl_fd = LS_INVALID_FD;
    }

    /* Delete ring file on clean shutdown */
    ls_ring_destroy(&g_rec.ring, 1);
    ls_mutex_unlock(&g_rec.init_mu);
}

int ls_recorder_is_active(void) {
    return atomic_load_explicit(&g_rec.active, memory_order_acquire);
}

const char *ls_recorder_proc_id(void) {
    return g_rec.proc_id;
}

uint32_t ls_recorder_pid(void) {
    return g_rec.pid ? g_rec.pid : ls_get_pid();
}

#ifndef _WIN32
__attribute__((destructor))
static void lockscope_lib_destructor(void) {
    ls_recorder_shutdown("exit");
}
#endif
