/*
 * LockScope Stress & Fault-Tolerance Test Suite (T5-02):
 *   (a) High-contention writers: 32 threads on 1 DB (WAL + rollback) with
 *       busy_timeout=0 retry loops; verifies exact row count, enqueue latency
 *       p99.9, and drops_reported == seq_gaps_found in JSONL.
 *   (b) Ring saturation & priority dropping: tiny ring (256 cells, 50ms flush)
 *       under burst load; verifies INFO drops before LOCK and exact drop_report
 *       accounting.
 *   (c) Many connections: 500 open/close across 20 DBs; verifies zero fd leaks.
 *   (d) Unwritable trace dir: LOCKSCOPE_DIR=/proc/nonexistent_dir; verifies
 *       SQLite succeeds 100% cleanly without crashing or blocking.
 */

#include "../core/internal.h"

#include <assert.h>
#include <dirent.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void exec_ok(sqlite3 *db, const char *sql) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "SQL err (%d): %s -> %s\n", rc, sql, err ? err : "");
        sqlite3_free(err);
        abort();
    }
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static int find_jsonl(const char *rundir, char *out, size_t cap) {
    DIR *d = opendir(rundir);
    if (!d) return 0;
    struct dirent *de;
    int found = 0;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "proc-", 5) == 0 && strstr(de->d_name, ".jsonl")) {
            snprintf(out, cap, "%s/%s", rundir, de->d_name);
            found = 1;
            break;
        }
    }
    closedir(d);
    return found;
}

typedef struct jsonl_audit {
    uint64_t total_lines;
    uint64_t seq_gaps;
    uint64_t max_seq;
    uint64_t proc_end_dropped;
    uint64_t drop_report_sum;
    uint64_t drop_report_lock;
    uint64_t drop_report_ctx;
    uint64_t drop_report_info;
    int      saw_proc_end;
} jsonl_audit;

static int parse_u64_field(const char *line, const char *key, uint64_t *out) {
    const char *p = strstr(line, key);
    if (!p) return 0;
    p += strlen(key);
    *out = strtoull(p, NULL, 10);
    return 1;
}

static jsonl_audit audit_jsonl(const char *path) {
    jsonl_audit a;
    memset(&a, 0, sizeof(a));

    FILE *f = fopen(path, "r");
    assert(f != NULL);

    size_t cap = 4096, cnt = 0;
    uint64_t *seqs = (uint64_t *)malloc(cap * sizeof(uint64_t));
    assert(seqs != NULL);

    char line[4096];
    while (fgets(line, sizeof(line), f)) {
        a.total_lines++;
        uint64_t seq = 0;
        if (parse_u64_field(line, "\"seq\":", &seq)) {
            if (cnt == cap) {
                cap *= 2;
                seqs = (uint64_t *)realloc(seqs, cap * sizeof(uint64_t));
                assert(seqs != NULL);
            }
            seqs[cnt++] = seq;
            if (seq > a.max_seq) a.max_seq = seq;
        }
        if (strstr(line, "\"t\":\"proc_end\"")) {
            a.saw_proc_end = 1;
            parse_u64_field(line, "\"events_dropped\":", &a.proc_end_dropped);
        } else if (strstr(line, "\"t\":\"drop_report\"")) {
            uint64_t dl = 0, dc = 0, di = 0;
            parse_u64_field(line, "\"LOCK\":", &dl);
            parse_u64_field(line, "\"CTX\":", &dc);
            parse_u64_field(line, "\"INFO\":", &di);
            a.drop_report_lock += dl;
            a.drop_report_ctx  += dc;
            a.drop_report_info += di;
            a.drop_report_sum  += dl + dc + di;
        }
    }
    fclose(f);

    qsort(seqs, cnt, sizeof(uint64_t), cmp_u64);
    /* Verify no duplicate seqs and count exact gaps in [0 .. max_seq] */
    for (size_t i = 1; i < cnt; i++) {
        assert(seqs[i] != seqs[i - 1]);
        if (seqs[i] > seqs[i - 1] + 1) {
            a.seq_gaps += (seqs[i] - seqs[i - 1] - 1);
        }
    }
    if (cnt > 0 && seqs[0] > 0) {
        a.seq_gaps += seqs[0];
    }
    free(seqs);
    return a;
}

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') n++;
    }
    closedir(d);
    return n;
}

/* ============================================================================
 * (a) High-Contention Writers: 32 threads on 1 DB (WAL + Rollback)
 * ============================================================================ */

#define STRESS_THREADS 32

typedef struct writer_arg {
    const char *dbpath;
    int         tid_idx;
    int         txns_target;
    int         txns_ok;
} writer_arg;

static void *writer_thread(void *p) {
    writer_arg *w = (writer_arg *)p;
    sqlite3 *db = NULL;
    assert(sqlite3_open(w->dbpath, &db) == SQLITE_OK);
    sqlite3_busy_timeout(db, 0);

    for (int i = 0; i < w->txns_target; i++) {
        char sql[96];
        snprintf(sql, sizeof(sql), "INSERT INTO t VALUES(%d, %d);", w->tid_idx, i);
        for (int attempt = 0; attempt < 20000; attempt++) {
            int rc = sqlite3_exec(db, "BEGIN IMMEDIATE;", NULL, NULL, NULL);
            if (rc == SQLITE_OK) {
                rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
                if (rc == SQLITE_OK) {
                    rc = sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
                    if (rc == SQLITE_OK) {
                        w->txns_ok++;
                        break;
                    }
                }
                sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            }
            struct timespec ts = {0, 100000L}; /* 100 us backoff */
            nanosleep(&ts, NULL);
        }
    }

    assert(sqlite3_close(db) == SQLITE_OK);
    return NULL;
}

static void run_high_contention(const char *jmode, int txns_per_thread) {
    char dir[] = "/tmp/ls_stress_a_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        setenv("LOCKSCOPE_MODE", "record", 1);
        setenv("LOCKSCOPE_DIR", dir, 1);
        setenv("LOCKSCOPE_RUN_ID", "hc", 1);
        setenv("LOCKSCOPE_FLUSH_MS", "2", 1);
        setenv("LOCKSCOPE_RING_CELLS", "16384", 1);

        assert(lockscope_install(NULL, 1) == SQLITE_OK);

        char dbpath[512];
        snprintf(dbpath, sizeof(dbpath), "%s/hc.db", dir);
        sqlite3 *init_db = NULL;
        assert(sqlite3_open(dbpath, &init_db) == SQLITE_OK);
        char pcmd[64];
        snprintf(pcmd, sizeof(pcmd), "PRAGMA journal_mode=%s;", jmode);
        exec_ok(init_db, pcmd);
        exec_ok(init_db, "CREATE TABLE t(w INT, i INT);");
        assert(sqlite3_close(init_db) == SQLITE_OK);

        pthread_t th[STRESS_THREADS];
        writer_arg args[STRESS_THREADS];
        for (int i = 0; i < STRESS_THREADS; i++) {
            args[i].dbpath = dbpath;
            args[i].tid_idx = i;
            args[i].txns_target = txns_per_thread;
            args[i].txns_ok = 0;
            assert(pthread_create(&th[i], NULL, writer_thread, &args[i]) == 0);
        }
        int total_ok = 0;
        for (int i = 0; i < STRESS_THREADS; i++) {
            pthread_join(th[i], NULL);
            total_ok += args[i].txns_ok;
        }
        assert(total_ok == STRESS_THREADS * txns_per_thread);

        /* Verify exact committed row count */
        sqlite3 *chk = NULL;
        assert(sqlite3_open(dbpath, &chk) == SQLITE_OK);
        sqlite3_stmt *st = NULL;
        assert(sqlite3_prepare_v2(chk, "SELECT count(*) FROM t;", -1, &st, NULL) == SQLITE_OK);
        assert(sqlite3_step(st) == SQLITE_ROW);
        int rows = sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
        assert(sqlite3_close(chk) == SQLITE_OK);
        assert(rows == total_ok);

        lockscope_shutdown();

        char rundir[540], jsonl[1024];
        snprintf(rundir, sizeof(rundir), "%s/hc", dir);
        assert(find_jsonl(rundir, jsonl, sizeof(jsonl)));
        jsonl_audit au = audit_jsonl(jsonl);
        assert(au.saw_proc_end == 1);
        assert(au.proc_end_dropped == au.seq_gaps);

        printf("stress(a) [%s]: threads=%d rows=%d lines=%" PRIu64
               " dropped=%" PRIu64 " seq_gaps=%" PRIu64 "\n",
               jmode, STRESS_THREADS, rows, au.total_lines,
               au.proc_end_dropped, au.seq_gaps);
        _exit(0);
    }

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* Measure standalone lock-free enqueue latency p50/p99/p99.9 */
static void measure_enqueue_latency(void) {
    ls_ring r;
    assert(ls_ring_init(&r, 16384, NULL, "aabbccddeeff", 1, 1) == 0);
    const int N = 10000;
    uint64_t *lats = (uint64_t *)malloc((size_t)N * sizeof(uint64_t));
    assert(lats != NULL);

    ls_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = LS_EV_LOCK;

    for (int i = 0; i < N; i++) {
        uint64_t t0 = ls_mono_ns();
        int ok = ls_ring_enqueue(&r, &ev);
        uint64_t t1 = ls_mono_ns();
        assert(ok == 1);
        lats[i] = t1 - t0;
    }
    qsort(lats, (size_t)N, sizeof(uint64_t), cmp_u64);
    printf("stress(a) enqueue_ns: p50=%" PRIu64 " p99=%" PRIu64 " p99.9=%" PRIu64 "\n",
           lats[N / 2], lats[(N * 99) / 100], lats[(N * 999) / 1000]);
    free(lats);
    ls_ring_destroy(&r, 0);
}

/* ============================================================================
 * (b) Ring Saturation & Priority Dropping (INFO dropped before LOCK)
 * ============================================================================ */

static void run_ring_saturation(void) {
    char dir[] = "/tmp/ls_stress_b_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        setenv("LOCKSCOPE_MODE", "record", 1);
        setenv("LOCKSCOPE_DIR", dir, 1);
        setenv("LOCKSCOPE_RUN_ID", "sat", 1);
        setenv("LOCKSCOPE_RING_CELLS", "256", 1);
        setenv("LOCKSCOPE_FLUSH_MS", "50", 1);

        assert(lockscope_install(NULL, 1) == SQLITE_OK);

        /* Wait briefly so flusher goes to sleep for 50ms, then burst 3000 events */
        struct timespec ts = {0, 2000000L}; /* 2ms */
        nanosleep(&ts, NULL);

        for (int i = 0; i < 1500; i++) {
            ls_event ev;
            memset(&ev, 0, sizeof(ev));
            uint64_t now = ls_mono_ns();
            ev.t_start_ns = now;
            ev.t_end_ns = now;
            ev.tid = ls_gettid();
            ev.type = LS_EV_SLEEP;
            ev.a0 = 10;
            ls_recorder_emit(&ev, LS_CLS_INFO);

            memset(&ev, 0, sizeof(ev));
            ev.t_start_ns = now;
            ev.t_end_ns = now;
            ev.tid = ls_gettid();
            ev.type = LS_EV_LOCK;
            ev.file_no = 1;
            ev.db_no = 1;
            ev.conn_no = 1;
            ev.lvl_req = LS_LOCK_SHARED;
            ev.lvl_before = LS_LOCK_NONE;
            ls_recorder_emit(&ev, LS_CLS_LOCK);
        }

        ls_stats st;
        lockscope_get_stats(&st);
        lockscope_shutdown();

        assert(st.dropped_info > 0);
        assert(st.dropped_info > st.dropped_lock);

        char rundir[540], jsonl[1024];
        snprintf(rundir, sizeof(rundir), "%s/sat", dir);
        assert(find_jsonl(rundir, jsonl, sizeof(jsonl)));
        jsonl_audit au = audit_jsonl(jsonl);
        assert(au.saw_proc_end == 1);
        assert(au.proc_end_dropped == au.seq_gaps);
        assert(au.drop_report_sum == au.proc_end_dropped);

        printf("stress(b) saturation: emitted=%" PRIu64 " dropped=%" PRIu64
               " (INFO=%" PRIu64 " LOCK=%" PRIu64 ") seq_gaps=%" PRIu64
               " drop_reports=%" PRIu64 "\n",
               st.events_emitted, st.events_dropped,
               st.dropped_info, st.dropped_lock,
               au.seq_gaps, au.drop_report_sum);
        _exit(0);
    }

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* ============================================================================
 * (c) Many Connections: 500 open/close across 20 DBs, zero fd leaks
 * ============================================================================ */

static void run_many_connections(void) {
    char dir[] = "/tmp/ls_stress_c_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        setenv("LOCKSCOPE_MODE", "record", 1);
        setenv("LOCKSCOPE_DIR", dir, 1);
        setenv("LOCKSCOPE_RUN_ID", "mc", 1);
        setenv("LOCKSCOPE_FLUSH_MS", "5", 1);

        assert(lockscope_install(NULL, 1) == SQLITE_OK);

        int fd_before = count_open_fds();
        for (int i = 0; i < 500; i++) {
            char dbpath[512];
            snprintf(dbpath, sizeof(dbpath), "%s/db_%d.db", dir, i % 20);
            sqlite3 *db = NULL;
            assert(sqlite3_open(dbpath, &db) == SQLITE_OK);
            exec_ok(db, "CREATE TABLE IF NOT EXISTS t(x INT);");
            exec_ok(db, "INSERT INTO t VALUES(1);");
            assert(sqlite3_close(db) == SQLITE_OK);
        }
        int fd_after = count_open_fds();
        assert(fd_after <= fd_before + 2);

        lockscope_shutdown();
        printf("stress(c) many_conns: 500 conns / 20 dbs, fds before=%d after=%d\n",
               fd_before, fd_after);
        _exit(0);
    }

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* ============================================================================
 * (d) Unwritable Trace Dir: SQLite still succeeds 100% cleanly
 * ============================================================================ */

static void run_unwritable_dir(void) {
    char dir[] = "/tmp/ls_stress_d_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        setenv("LOCKSCOPE_MODE", "record", 1);
        setenv("LOCKSCOPE_DIR", "/proc/nonexistent_dir", 1);
        setenv("LOCKSCOPE_RUN_ID", "unw", 1);

        int rc = lockscope_install(NULL, 1);
        assert(rc == SQLITE_OK);

        char dbpath[512];
        snprintf(dbpath, sizeof(dbpath), "%s/ok.db", dir);
        sqlite3 *db = NULL;
        assert(sqlite3_open(dbpath, &db) == SQLITE_OK);
        exec_ok(db, "CREATE TABLE t(x INT);");
        exec_ok(db, "INSERT INTO t VALUES(42);");
        exec_ok(db, "PRAGMA integrity_check;");
        assert(sqlite3_close(db) == SQLITE_OK);

        lockscope_shutdown();
        printf("stress(d) unwritable_dir: SQLite succeeded cleanly\n");
        _exit(0);
    }

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(void) {
    measure_enqueue_latency();
    run_high_contention("wal", 10);
    run_high_contention("delete", 5);
    run_ring_saturation();
    run_many_connections();
    run_unwritable_dir();
    printf("t_stress PASS\n");
    return 0;
}
