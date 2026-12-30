/*
 * LockScope WAL-index Read-Only Peek (T2-04).
 *
 * Captures the region-0 pointer returned by xShmMap, clears it safely on
 * xShmUnmap under a per-file mutex, and reads the two 48-byte WalIndexHdr
 * copies plus WalCkptInfo (136 bytes total) using relaxed 32-bit atomic loads.
 *
 * Layout verified against SQLite 3.55.0 sqlite3.c (lines 68550-68670):
 *   Words  0..11 (bytes  0..47): WalIndexHdr copy 1
 *     word  0: iVersion
 *     word  1: unused
 *     word  2: iChange
 *     word  3: [isInit(8) | bigEndCksum(8) | szPage(16)]
 *     word  4: mxFrame
 *     word  5: nPage
 *     word  6..7: aFrameCksum[2]
 *     word  8..9: aSalt[2]
 *     word 10..11: aCksum[2]
 *   Words 12..23 (bytes 48..95): WalIndexHdr copy 2 (identical layout)
 *   Words 24..33 (bytes 96..135): WalCkptInfo
 *     word 24: nBackfill
 *     word 25..29: aReadMark[0..4]
 *     word 30..31: aLock[0..7]
 *     word 32: nBackfillAttempted
 *     word 33: notUsed0
 */

#include "internal.h"

#include <string.h>

void ls_walpeek_on_map(ls_file *f, int iPg, int pgsz, void *pMem) {
    if (!f || iPg != 0 || !pMem || pgsz < 136) return;
    pthread_mutex_lock(&f->shm_mu);
    f->shm0 = (volatile uint32_t *)pMem;
    f->shm0_sz = pgsz;
    pthread_mutex_unlock(&f->shm_mu);
}

void ls_walpeek_on_unmap(ls_file *f) {
    if (!f) return;
    pthread_mutex_lock(&f->shm_mu);
    f->shm0 = NULL;
    f->shm0_sz = 0;
    pthread_mutex_unlock(&f->shm_mu);
}

void ls_walpeek_sample(ls_file *f, uint32_t conn_no) {
    if (!f || !g_ls_cfg.wal_peek || !ls_recorder_is_active()) return;

    uint32_t w[34];
    pthread_mutex_lock(&f->shm_mu);
    if (!f->shm0 || f->shm0_sz < 136) {
        pthread_mutex_unlock(&f->shm_mu);
        return;
    }
    const _Atomic uint32_t *base = (const _Atomic uint32_t *)(const void *)f->shm0;
    for (int i = 0; i < 34; i++) {
        w[i] = atomic_load_explicit(&base[i], memory_order_relaxed);
    }
    pthread_mutex_unlock(&f->shm_mu);

    /* Compare the two 12-word WalIndexHdr copies to detect torn reads */
    int torn = 0;
    for (int i = 0; i < 12; i++) {
        if (w[i] != w[12 + i]) {
            torn = 1;
            break;
        }
    }

    uint32_t i_change = w[2];
    uint16_t sz_page = (uint16_t)(w[3] >> 16);
    uint32_t mx_frame = w[4];
    uint32_t n_backfill = w[24];
    uint32_t rm0 = w[25];
    uint32_t rm1 = w[26];
    uint32_t rm2 = w[27];
    uint32_t rm3 = w[28];
    uint32_t rm4 = w[29];
    uint32_t n_backfill_att = w[32];

    uint64_t now = ls_mono_ns();
    ls_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.t_start_ns = now;
    ev.t_end_ns = now;
    ev.type = LS_EV_WAL_PEEK;
    ev.flags = torn ? LS_F_WAL_TORN : 0;
    ev.tid = ls_gettid();
    ev.conn_no = conn_no;
    ev.file_no = f->file_no;
    ev.db_no = f->db_no;
    ev.a0 = ((uint64_t)mx_frame << 32) | (uint64_t)n_backfill;
    ev.a1 = ((uint64_t)n_backfill_att << 32) | (uint64_t)i_change;
    ev.a2 = ((uint64_t)rm0 << 32) | (uint64_t)rm1;
    ev.a3 = ((uint64_t)rm2 << 32) | (uint64_t)rm3;
    ev.stmt_no = rm4;
    ev.active_stmts = sz_page;

    ls_recorder_emit(&ev, LS_CLS_INFO);
}
