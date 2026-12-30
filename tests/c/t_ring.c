/*
 * Unit tests for LockScope Vyukov MPSC Ring Buffer (T1-04).
 * Covers: FIFO ordering, wrap-around, 8-producer contention + drop accounting,
 * and file-backed ring binary header layout. TSan-clean.
 */

#include "../core/internal.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void test_fifo_and_wraparound(void) {
    ls_ring r;
    assert(ls_ring_init(&r, 256, NULL, "abcdef012345", 1000, 42) == 0);
    assert(r.cell_count == 256);

    const uint64_t N = 50000;
    uint64_t enq = 0, deq = 0;
    while (deq < N) {
        for (int b = 0; b < 64 && enq < N; b++) {
            ls_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.seq = enq + 1;
            ev.a0 = enq * 7 + 3;
            ev.type = LS_EV_LOCK;
            if (ls_ring_enqueue(&r, &ev)) {
                enq++;
            } else {
                break;
            }
        }
        ls_event out;
        while (ls_ring_dequeue(&r, &out)) {
            assert(out.seq == deq + 1);
            assert(out.a0 == deq * 7 + 3);
            assert(out.type == LS_EV_LOCK);
            deq++;
        }
    }
    assert(enq == N && deq == N);
    assert(ls_ring_fill(&r) == 0);
    ls_ring_destroy(&r, 0);
}

#define NUM_PRODUCERS 8
#define EVENTS_PER_PROD 15000

typedef struct prod_arg {
    ls_ring         *ring;
    uint32_t         id;
    _Atomic uint64_t *seq_gen;
    uint64_t         ok_cnt;
    uint64_t         drop_cnt;
} prod_arg;

static void *producer_fn(void *p) {
    prod_arg *a = (prod_arg *)p;
    for (int i = 0; i < EVENTS_PER_PROD; i++) {
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.seq = atomic_fetch_add_explicit(a->seq_gen, 1, memory_order_relaxed);
        ev.tid = a->id + 1;
        ev.a0 = (uint64_t)i;
        ev.a1 = ev.seq ^ 0xA5A5A5A5ULL;
        ev.type = LS_EV_LOCK;
        if (ls_ring_enqueue(a->ring, &ev)) {
            a->ok_cnt++;
        } else {
            a->drop_cnt++;
        }
    }
    return NULL;
}

typedef struct cons_arg {
    ls_ring     *ring;
    _Atomic int *done;
    uint64_t     deq_cnt;
} cons_arg;

static void *consumer_fn(void *p) {
    cons_arg *a = (cons_arg *)p;
    ls_event ev;
    for (;;) {
        if (ls_ring_dequeue(a->ring, &ev)) {
            assert(ev.type == LS_EV_LOCK);
            assert(ev.a1 == (ev.seq ^ 0xA5A5A5A5ULL));
            a->deq_cnt++;
        } else if (atomic_load_explicit(a->done, memory_order_acquire)) {
            /* Final drain */
            while (ls_ring_dequeue(a->ring, &ev)) {
                assert(ev.type == LS_EV_LOCK);
                assert(ev.a1 == (ev.seq ^ 0xA5A5A5A5ULL));
                a->deq_cnt++;
            }
            break;
        } else {
            sched_yield();
        }
    }
    return NULL;
}

static void test_mpsc_contention(void) {
    ls_ring r;
    /* Small ring (512 cells) so contention and drops actually happen */
    assert(ls_ring_init(&r, 512, NULL, "deadbeef1234", 2000, 99) == 0);

    _Atomic uint64_t seq_gen = 1;
    _Atomic int done = 0;

    pthread_t cth;
    cons_arg carg = { .ring = &r, .done = &done, .deq_cnt = 0 };
    assert(pthread_create(&cth, NULL, consumer_fn, &carg) == 0);

    pthread_t pth[NUM_PRODUCERS];
    prod_arg pargs[NUM_PRODUCERS];
    for (int i = 0; i < NUM_PRODUCERS; i++) {
        pargs[i].ring = &r;
        pargs[i].id = (uint32_t)i;
        pargs[i].seq_gen = &seq_gen;
        pargs[i].ok_cnt = 0;
        pargs[i].drop_cnt = 0;
        assert(pthread_create(&pth[i], NULL, producer_fn, &pargs[i]) == 0);
    }

    uint64_t total_ok = 0, total_drop = 0;
    for (int i = 0; i < NUM_PRODUCERS; i++) {
        pthread_join(pth[i], NULL);
        total_ok += pargs[i].ok_cnt;
        total_drop += pargs[i].drop_cnt;
    }

    atomic_store_explicit(&done, 1, memory_order_release);
    pthread_join(cth, NULL);

    assert(total_ok + total_drop == (uint64_t)NUM_PRODUCERS * EVENTS_PER_PROD);
    assert(carg.deq_cnt == total_ok);
    printf("t_ring MPSC: ok=%llu drop=%llu deq=%llu\n",
           (unsigned long long)total_ok,
           (unsigned long long)total_drop,
           (unsigned long long)carg.deq_cnt);

    ls_ring_destroy(&r, 0);
}

static void test_file_backed_header(void) {
    char path[] = "/tmp/ls_test_ring_XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    close(fd);

    ls_ring r;
    assert(ls_ring_init(&r, 128, path, "112233445566", 123456789ULL, 777) == 0);
    assert(r.hdr->magic == LOCKSCOPE_RING_MAGIC);
    assert(r.hdr->version == LOCKSCOPE_SCHEMA_VERSION);
    assert(r.hdr->cell_count == 128);
    assert(r.hdr->cell_size == 256);
    assert(strcmp(r.hdr->proc_id, "112233445566") == 0);
    assert(r.hdr->pid == 777);

    /* Enqueue 5 events without consuming and check recovery invariant */
    for (uint32_t i = 0; i < 5; i++) {
        ls_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.seq = 10 + i;
        ev.type = LS_EV_LOCK;
        assert(ls_ring_enqueue(&r, &ev) == 1);
    }

    /* Verify raw file bytes match header + recovery invariant */
    uint32_t recovered = 0;
    uint64_t flushed = atomic_load(&r.hdr->flushed_upto);
    for (uint32_t i = 0; i < r.cell_count; i++) {
        uint64_t turn = atomic_load(&r.cells[i].turn);
        if (turn > 0 && ((turn - 1) & (r.cell_count - 1)) == i && (turn - 1) >= flushed) {
            assert(r.cells[i].ev.seq == 10 + i);
            recovered++;
        }
    }
    assert(recovered == 5);
    ls_ring_destroy(&r, 1);
    assert(access(path, F_OK) != 0);
}

int main(void) {
    test_fifo_and_wraparound();
    test_mpsc_contention();
    test_file_backed_header();
    printf("t_ring PASS\n");
    return 0;
}
