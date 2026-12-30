/*
 * Differential Pass-Through Runner (T1-02 / make test-passthrough).
 * Usage: diff_runner <mode: baseline|passthrough|record> <journal_mode> <seed> <db_path>
 *
 * Runs a deterministic SQLite workload (DDL, CRUD, transactions, savepoints,
 * rollbacks, mmap, ATTACH, VACUUM, multi-connection reads/writes, integrity_check)
 * and prints a deterministic digest to stdout so baseline vs passthrough vs record
 * can be verified byte-for-byte identical.
 */

#include "lockscope.h"
#include "sqlite3.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static void die_sql(sqlite3 *db, const char *ctx, int rc) {
    fprintf(stderr, "ERROR [%s] rc=%d: %s\n", ctx, rc,
            db ? sqlite3_errmsg(db) : "no db");
    exit(2);
}

static void exec_ok(sqlite3 *db, const char *sql) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "SQL failed (%d): %s -> %s\n", rc, sql, err ? err : "");
        sqlite3_free(err);
        exit(2);
    }
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "Usage: %s <baseline|passthrough|record> <journal_mode> <seed> <db_path>\n",
                argv[0]);
        return 1;
    }

    const char *mode = argv[1];
    const char *jmode = argv[2];
    uint64_t seed = strtoull(argv[3], NULL, 10);
    if (seed == 0) seed = 1;
    const char *db_path = argv[4];

    if (strcmp(mode, "passthrough") == 0) {
        setenv("LOCKSCOPE_MODE", "passthrough", 1);
        if (lockscope_install(NULL, 1) != SQLITE_OK) {
            fprintf(stderr, "lockscope_install(passthrough) failed\n");
            return 2;
        }
    } else if (strcmp(mode, "record") == 0) {
        setenv("LOCKSCOPE_MODE", "record", 1);
        if (lockscope_install(NULL, 1) != SQLITE_OK) {
            fprintf(stderr, "lockscope_install(record) failed\n");
            return 2;
        }
    } else if (strcmp(mode, "baseline") != 0) {
        fprintf(stderr, "Unknown mode: %s\n", mode);
        return 1;
    }

    sqlite3 *db = NULL, *reader = NULL;
    int rc = sqlite3_open(db_path, &db);
    if (rc != SQLITE_OK) die_sql(db, "open main", rc);
    rc = sqlite3_open(db_path, &reader);
    if (rc != SQLITE_OK) die_sql(reader, "open reader", rc);

    char pragma_sql[128];
    snprintf(pragma_sql, sizeof(pragma_sql), "PRAGMA journal_mode=%s;", jmode);
    exec_ok(db, pragma_sql);
    exec_ok(db, "PRAGMA mmap_size=33554432;");
    exec_ok(db, "CREATE TABLE IF NOT EXISTS kv(k INTEGER PRIMARY KEY, v INTEGER, tag TEXT);");

    uint64_t rng = seed;
    int busy_count = 0;

    for (int step = 0; step < 120; step++) {
        uint64_t r = xorshift64(&rng);
        int op = (int)(r % 6);
        int key = (int)((r >> 8) % 64);
        int val = (int)((r >> 16) % 10000);

        char sql[256];
        if (op == 0 || op == 1) {
            snprintf(sql, sizeof(sql),
                     "INSERT OR REPLACE INTO kv VALUES(%d, %d, 'v%d');",
                     key, val, val % 100);
            exec_ok(db, sql);
        } else if (op == 2) {
            snprintf(sql, sizeof(sql), "DELETE FROM kv WHERE k=%d;", key);
            exec_ok(db, sql);
        } else if (op == 3) {
            /* Savepoint + partial rollback */
            exec_ok(db, "BEGIN;");
            snprintf(sql, sizeof(sql),
                     "INSERT OR REPLACE INTO kv VALUES(%d, %d, 'sp');",
                     key, val);
            exec_ok(db, sql);
            exec_ok(db, "SAVEPOINT sp1;");
            snprintf(sql, sizeof(sql),
                     "UPDATE kv SET v=v+1 WHERE k=%d;", key);
            exec_ok(db, sql);
            if (r & 1) {
                exec_ok(db, "ROLLBACK TO sp1;");
            }
            exec_ok(db, "RELEASE sp1;");
            exec_ok(db, "COMMIT;");
        } else if (op == 4) {
            /* Multi-connection read */
            sqlite3_stmt *st = NULL;
            rc = sqlite3_prepare_v2(reader, "SELECT count(*), coalesce(sum(v),0) FROM kv;",
                                    -1, &st, NULL);
            if (rc != SQLITE_OK) die_sql(reader, "prep reader", rc);
            rc = sqlite3_step(st);
            if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
                if ((rc & 0xff) == SQLITE_BUSY) busy_count++;
                else die_sql(reader, "step reader", rc);
            }
            sqlite3_finalize(st);
        } else {
            /* Update inside explicit transaction */
            exec_ok(db, "BEGIN IMMEDIATE;");
            snprintf(sql, sizeof(sql), "UPDATE kv SET v=v+7 WHERE k=%d;", key);
            exec_ok(db, sql);
            exec_ok(db, "COMMIT;");
        }
    }

    /* ATTACH + DETACH + VACUUM */
    char att_path[512];
    snprintf(att_path, sizeof(att_path), "%s.att", db_path);
    char att_sql[640];
    snprintf(att_sql, sizeof(att_sql), "ATTACH DATABASE '%s' AS aux;", att_path);
    exec_ok(db, att_sql);
    exec_ok(db, "CREATE TABLE IF NOT EXISTS aux.a(x INT); INSERT INTO aux.a VALUES(123);");
    exec_ok(db, "DETACH DATABASE aux;");
    unlink(att_path);

    if (strcmp(jmode, "wal") == 0) {
        exec_ok(db, "PRAGMA wal_checkpoint(TRUNCATE);");
    }
    exec_ok(db, "VACUUM;");

    /* Compute deterministic digest of table contents + integrity_check */
    sqlite3_stmt *st = NULL;
    uint64_t hash = 14695981039346656037ULL;
    int64_t row_count = 0;
    rc = sqlite3_prepare_v2(db, "SELECT k, v, tag FROM kv ORDER BY k;", -1, &st, NULL);
    if (rc != SQLITE_OK) die_sql(db, "digest prep", rc);
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int64_t k = sqlite3_column_int64(st, 0);
        int64_t v = sqlite3_column_int64(st, 1);
        const unsigned char *t = sqlite3_column_text(st, 2);
        hash ^= (uint64_t)k; hash *= 1099511628211ULL;
        hash ^= (uint64_t)v; hash *= 1099511628211ULL;
        if (t) {
            for (const unsigned char *p = t; *p; p++) {
                hash ^= *p; hash *= 1099511628211ULL;
            }
        }
        row_count++;
    }
    sqlite3_finalize(st);

    rc = sqlite3_prepare_v2(db, "PRAGMA integrity_check;", -1, &st, NULL);
    if (rc != SQLITE_OK) die_sql(db, "ic prep", rc);
    const char *ic = "fail";
    if (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *s = sqlite3_column_text(st, 0);
        if (s) ic = (const char *)s;
    }
    printf("rows=%" PRId64 " hash=%016" PRIx64 " integrity=%s busy=%d\n",
           row_count, hash, ic, busy_count);
    sqlite3_finalize(st);

    sqlite3_close(reader);
    sqlite3_close(db);

    if (strcmp(mode, "record") == 0) {
        lockscope_shutdown();
    }
    return 0;
}
