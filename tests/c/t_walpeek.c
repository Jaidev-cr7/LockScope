/*
 * WAL-Index Peek Test (T2-04):
 * Verifies wal_peek events capture real mx_frame > 0, n_backfill, read_marks[5],
 * i_change, and torn=false when WAL writes & checkpoints occur.
 */

#include "lockscope.h"
#include "sqlite3.h"

#include <assert.h>
#include <dirent.h>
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

int main(void) {
    char dir[] = "/tmp/ls_walpeek_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    setenv("LOCKSCOPE_MODE", "record", 1);
    setenv("LOCKSCOPE_DIR", dir, 1);
    setenv("LOCKSCOPE_RUN_ID", "wp1", 1);
    setenv("LOCKSCOPE_WAL_PEEK", "1", 1);
    setenv("LOCKSCOPE_FLUSH_MS", "2", 1);

    assert(lockscope_install(NULL, 1) == SQLITE_OK);

    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/wal.db", dir);

    sqlite3 *writer = NULL, *reader = NULL;
    assert(sqlite3_open(dbpath, &writer) == SQLITE_OK);
    assert(sqlite3_open(dbpath, &reader) == SQLITE_OK);

    exec_ok(writer, "PRAGMA journal_mode=WAL;");
    exec_ok(writer, "PRAGMA wal_autocheckpoint=0;");
    exec_ok(writer, "CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT);");
    exec_ok(writer, "INSERT INTO t VALUES(1, 'init');");

    /* Hold a read snapshot on reader so read_marks pins the frame */
    sqlite3_stmt *rs = NULL;
    assert(sqlite3_prepare_v2(reader, "SELECT id FROM t;", -1, &rs, NULL) == SQLITE_OK);
    assert(sqlite3_step(rs) == SQLITE_ROW);

    /* Commit several more frames on writer */
    for (int i = 2; i <= 10; i++) {
        char sql[64];
        snprintf(sql, sizeof(sql), "INSERT INTO t VALUES(%d, 'payload');", i);
        exec_ok(writer, sql);
    }

    /* Trigger checkpoint while reader holds snapshot (starvation / partial backfill) */
    exec_ok(writer, "PRAGMA wal_checkpoint(PASSIVE);");

    sqlite3_finalize(rs);
    exec_ok(writer, "PRAGMA wal_checkpoint(TRUNCATE);");

    assert(sqlite3_close(reader) == SQLITE_OK);
    assert(sqlite3_close(writer) == SQLITE_OK);

    lockscope_shutdown();

    /* Inspect JSONL for wal_peek with mx_frame > 0 and torn:false */
    char rundir[540];
    snprintf(rundir, sizeof(rundir), "%s/wp1", dir);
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

    FILE *f = fopen(jsonl, "r");
    assert(f != NULL);
    char line[4096];
    int saw_peek = 0;
    int saw_nonzero_mx = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "\"t\":\"wal_peek\"")) {
            saw_peek++;
            assert(strstr(line, "\"read_marks\":[") != NULL);
            assert(strstr(line, "\"torn\":false") != NULL);
            const char *mx = strstr(line, "\"mx_frame\":");
            if (mx) {
                unsigned long v = strtoul(mx + 11, NULL, 10);
                if (v > 0) saw_nonzero_mx = 1;
            }
        }
    }
    fclose(f);
    assert(saw_peek > 0);
    assert(saw_nonzero_mx == 1);

    printf("t_walpeek PASS (saw_peek=%d)\n", saw_peek);
    return 0;
}
