/*
 * Correlation Engine Tests (T2-01, T2-02, T2-03):
 * - 1000+ open/close address-reuse cycles: monotonic never-reused conn_no
 * - ctx_level E / S / M / N
 * - SQL functions lockscope_conn_id(), lockscope_tag(), lockscope_note()
 * - Same-process multi-thread contention
 */

#include "lockscope.h"
#include "sqlite3.h"

#include <assert.h>
#include <dirent.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static int64_t query_i64(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW);
    int64_t v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

typedef struct worker_arg {
    const char *dbpath;
    int         id;
} worker_arg;

static void *thread_worker(void *arg) {
    worker_arg *w = (worker_arg *)arg;
    sqlite3 *db = NULL;
    assert(sqlite3_open(w->dbpath, &db) == SQLITE_OK);
    sqlite3_busy_timeout(db, 2000);
    char tag[32];
    snprintf(tag, sizeof(tag), "thr-%d", w->id);
    assert(lockscope_tag_connection(db, tag) == SQLITE_OK);

    for (int i = 0; i < 20; i++) {
        char sql[64];
        snprintf(sql, sizeof(sql), "INSERT INTO mt VALUES(%d, %d);", w->id, i);
        exec_ok(db, sql);
    }
    assert(sqlite3_close(db) == SQLITE_OK);
    return NULL;
}

static int file_contains(const char *path, const char *needle) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[4096];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, needle)) {
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

int main(void) {
    char dir[] = "/tmp/ls_corr_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    setenv("LOCKSCOPE_MODE", "record", 1);
    setenv("LOCKSCOPE_DIR", dir, 1);
    setenv("LOCKSCOPE_RUN_ID", "corr1", 1);
    setenv("LOCKSCOPE_FLUSH_MS", "2", 1);

    assert(lockscope_install(NULL, 1) == SQLITE_OK);

    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/corr.db", dir);

    /* 1. 1050 open/close cycles: conn_no must be strictly monotonic */
    uint32_t prev_id = 0;
    for (int i = 0; i < 1050; i++) {
        sqlite3 *db = NULL;
        assert(sqlite3_open(":memory:", &db) == SQLITE_OK);
        uint32_t cid = lockscope_conn_id(db);
        assert(cid > prev_id);
        prev_id = cid;
        assert(sqlite3_close(db) == SQLITE_OK);
    }

    /* 2. SQL functions + ctx_level S / M / E */
    sqlite3 *db = NULL;
    assert(sqlite3_open(dbpath, &db) == SQLITE_OK);
    exec_ok(db, "CREATE TABLE mt(w INT, i INT);");
    exec_ok(db, "INSERT INTO mt VALUES(0,1),(0,2),(0,3);");

    int64_t cid_sql = query_i64(db, "SELECT lockscope_conn_id();");
    assert(cid_sql == (int64_t)lockscope_conn_id(db));
    assert(query_i64(db, "SELECT lockscope_tag('main-worker');") == cid_sql);
    exec_ok(db, "SELECT lockscope_note('hello-note');");

    /* ctx_level = E via lockscope_set_context */
    lockscope_set_context("/* exact */ INSERT INTO mt VALUES(9,9)", 42);
    exec_ok(db, "INSERT INTO mt VALUES(9,9);");
    lockscope_clear_context();

    /* ctx_level = M: two interleaved cursors active simultaneously */
    sqlite3_stmt *s1 = NULL, *s2 = NULL;
    assert(sqlite3_prepare_v2(db, "SELECT * FROM mt;", -1, &s1, NULL) == SQLITE_OK);
    assert(sqlite3_prepare_v2(db, "INSERT INTO mt VALUES(8,8);", -1, &s2, NULL) == SQLITE_OK);
    assert(sqlite3_step(s1) == SQLITE_ROW); /* s1 active (1) */
    assert(sqlite3_step(s2) == SQLITE_DONE); /* s2 runs while s1 is active (2 -> M!) */
    sqlite3_finalize(s2);
    sqlite3_finalize(s1);
    assert(sqlite3_close(db) == SQLITE_OK);

    /* 3. Multi-threaded same-process contention */
    pthread_t t1, t2;
    worker_arg w1 = { dbpath, 1 }, w2 = { dbpath, 2 };
    assert(pthread_create(&t1, NULL, thread_worker, &w1) == 0);
    assert(pthread_create(&t2, NULL, thread_worker, &w2) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);

    lockscope_shutdown();

    /* Verify trace contents */
    char rundir[540];
    snprintf(rundir, sizeof(rundir), "%s/corr1", dir);
    DIR *d = opendir(rundir);
    assert(d != NULL);
    char jsonl[1024] = {0};
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "proc-", 5) == 0 && strstr(de->d_name, ".jsonl")) {
            snprintf(jsonl, sizeof(jsonl), "%s/%s", rundir, de->d_name);
            break;
        }
    }
    closedir(d);
    assert(jsonl[0] != '\0');

    assert(file_contains(jsonl, "\"t\":\"conn_tag\""));
    assert(file_contains(jsonl, "\"tag\":\"main-worker\""));
    assert(file_contains(jsonl, "\"t\":\"app_note\""));
    assert(file_contains(jsonl, "\"ctx\":\"E\""));
    assert(file_contains(jsonl, "\"ctx\":\"S\""));
    assert(file_contains(jsonl, "\"ctx\":\"M\""));
    assert(file_contains(jsonl, "\"t\":\"txn\""));

    printf("t_corr PASS (prev_id=%u)\n", prev_id);
    return 0;
}
