/*
 * VFS Pass-Through Completeness Test (T1-01, T1-02).
 * Verifies DELETE/WAL/mmap/ATTACH/VACUUM/locking_mode=EXCLUSIVE, VFSNAME prefix,
 * and clean failure on invalid path (pMethods == NULL).
 */

#include "lockscope.h"
#include "sqlite3.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void exec_ok(sqlite3 *db, const char *sql) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "SQL failed (%d): %s -> %s\n", rc, sql, err ? err : "");
        sqlite3_free(err);
        abort();
    }
}

int main(void) {
    setenv("LOCKSCOPE_MODE", "passthrough", 1);
    assert(lockscope_install(NULL, 1) == SQLITE_OK);

    char dir[] = "/tmp/ls_vfs_basic_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    char db1[512], db2[512];
    snprintf(db1, sizeof(db1), "%s/main.db", dir);
    snprintf(db2, sizeof(db2), "%s/att.db", dir);

    /* 1. Failed xOpen must not crash (pMethods == NULL) */
    sqlite3 *bad = NULL;
    int rc = sqlite3_open_v2("/nonexistent_dir_xyz/nope.db", &bad,
                             SQLITE_OPEN_READWRITE, LOCKSCOPE_VFS_NAME);
    assert(rc != SQLITE_OK);
    if (bad) sqlite3_close(bad);

    /* 2. Open main DB, verify SQLITE_FCNTL_VFSNAME prefix */
    sqlite3 *db = NULL;
    assert(sqlite3_open_v2(db1, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                           LOCKSCOPE_VFS_NAME) == SQLITE_OK);

    char *vfsname = NULL;
    rc = sqlite3_file_control(db, "main", SQLITE_FCNTL_VFSNAME, &vfsname);
    assert(rc == SQLITE_OK && vfsname != NULL);
    assert(strncmp(vfsname, "lockscope/", 10) == 0);
    sqlite3_free(vfsname);

    /* 3. DELETE mode CRUD + VACUUM */
    exec_ok(db, "PRAGMA journal_mode=DELETE;");
    exec_ok(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, val TEXT);");
    exec_ok(db, "BEGIN; INSERT INTO t VALUES(1,'a'),(2,'b'),(3,'c'); COMMIT;");
    exec_ok(db, "DELETE FROM t WHERE id=2;");
    exec_ok(db, "VACUUM;");

    /* 4. WAL mode + mmap (v2 shm + v3 xFetch/xUnfetch) */
    exec_ok(db, "PRAGMA journal_mode=WAL;");
    exec_ok(db, "PRAGMA mmap_size=67108864;");
    exec_ok(db, "INSERT INTO t VALUES(4,'d'),(5,'e');");
    exec_ok(db, "PRAGMA wal_checkpoint(TRUNCATE);");

    /* 5. ATTACH */
    char attach_sql[600];
    snprintf(attach_sql, sizeof(attach_sql), "ATTACH DATABASE '%s' AS aux;", db2);
    exec_ok(db, attach_sql);
    exec_ok(db, "CREATE TABLE aux.u(x INT); INSERT INTO aux.u VALUES(42);");
    exec_ok(db, "DETACH DATABASE aux;");

    /* 6. locking_mode=EXCLUSIVE */
    exec_ok(db, "PRAGMA locking_mode=EXCLUSIVE;");
    exec_ok(db, "INSERT INTO t VALUES(6,'f');");
    exec_ok(db, "PRAGMA locking_mode=NORMAL;");
    exec_ok(db, "PRAGMA integrity_check;");

    assert(sqlite3_close(db) == SQLITE_OK);

    /* Cleanup */
    unlink(db1);
    char tmp[528];
    snprintf(tmp, sizeof(tmp), "%s-wal", db1); unlink(tmp);
    snprintf(tmp, sizeof(tmp), "%s-shm", db1); unlink(tmp);
    unlink(db2);
    rmdir(dir);

    printf("t_vfs_basic PASS\n");
    return 0;
}
