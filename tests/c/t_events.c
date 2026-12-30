/*
 * Event Emission Test (T1-05): Rollback & WAL contention producing JSONL events
 * with matching shadow lock levels and required fields.
 */

#include "lockscope.h"
#include "sqlite3.h"

#include <assert.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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
    char dir[] = "/tmp/ls_events_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    setenv("LOCKSCOPE_MODE", "record", 1);
    setenv("LOCKSCOPE_DIR", dir, 1);
    setenv("LOCKSCOPE_RUN_ID", "run1", 1);
    setenv("LOCKSCOPE_FLUSH_MS", "2", 1);

    assert(lockscope_install(NULL, 1) == SQLITE_OK);

    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/test.db", dir);

    sqlite3 *c1 = NULL, *c2 = NULL;
    assert(sqlite3_open(dbpath, &c1) == SQLITE_OK);
    assert(sqlite3_open(dbpath, &c2) == SQLITE_OK);

    exec_ok(c1, "PRAGMA journal_mode=DELETE;");
    exec_ok(c1, "CREATE TABLE t(x INT);");

    /* Rollback contention: c1 holds RESERVED, c2 tries write with short busy_timeout */
    exec_ok(c1, "BEGIN IMMEDIATE;");
    exec_ok(c1, "INSERT INTO t VALUES(1);");

    sqlite3_busy_timeout(c2, 30);
    int rc = sqlite3_exec(c2, "INSERT INTO t VALUES(2);", NULL, NULL, NULL);
    assert((rc & 0xff) == SQLITE_BUSY);
    lockscope_note_error(c2, rc, "busy in rollback");

    exec_ok(c1, "COMMIT;");
    exec_ok(c2, "INSERT INTO t VALUES(2);");

    /* WAL contention */
    exec_ok(c1, "PRAGMA journal_mode=WAL;");
    exec_ok(c1, "BEGIN IMMEDIATE;");
    exec_ok(c1, "INSERT INTO t VALUES(3);");

    rc = sqlite3_exec(c2, "BEGIN IMMEDIATE;", NULL, NULL, NULL);
    assert((rc & 0xff) == SQLITE_BUSY);

    exec_ok(c1, "COMMIT;");
    exec_ok(c2, "INSERT INTO t VALUES(4);");

    assert(sqlite3_close(c1) == SQLITE_OK);
    assert(sqlite3_close(c2) == SQLITE_OK);

    lockscope_shutdown();

    /* Locate proc-*.jsonl and verify core event types */
    char rundir[540];
    snprintf(rundir, sizeof(rundir), "%s/run1", dir);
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

    /* Verify restrictive permissions (0700 trace dir, 0600 JSONL file) */
    struct stat st_dir, st_file;
    assert(stat(rundir, &st_dir) == 0);
    assert((st_dir.st_mode & 0777) == 0700);
    assert(stat(jsonl, &st_file) == 0);
    assert((st_file.st_mode & 0777) == 0600);

    assert(file_contains(jsonl, "\"t\":\"proc_start\""));
    assert(file_contains(jsonl, "\"t\":\"db_open\""));
    assert(file_contains(jsonl, "\"t\":\"file_open\""));
    assert(file_contains(jsonl, "\"t\":\"conn_open\""));
    assert(file_contains(jsonl, "\"t\":\"conn_bind\""));
    assert(file_contains(jsonl, "\"t\":\"lock\""));
    assert(file_contains(jsonl, "\"t\":\"unlock\""));
    assert(file_contains(jsonl, "\"t\":\"shm_lock\""));
    assert(file_contains(jsonl, "\"t\":\"sleep\""));
    assert(file_contains(jsonl, "\"t\":\"app_error\""));
    assert(file_contains(jsonl, "\"t\":\"file_close\""));
    assert(file_contains(jsonl, "\"t\":\"proc_end\""));
    /* Verify BUSY lock was recorded */
    assert(file_contains(jsonl, "\"rc\":5,\"ok\":false"));

    printf("t_events PASS (%s)\n", jsonl);
    return 0;
}
