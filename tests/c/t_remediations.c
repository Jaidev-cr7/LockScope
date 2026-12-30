/*
 * Native Limitation Remediations Test Suite:
 *   1. ATTACH DATABASE handle correlation (via="attach", non-zero conn_no on locks)
 *   2. sqlite3_trace_v2 callback replacement detection ("trace_v2_replaced_suspected")
 *   3. WAL locking_mode=EXCLUSIVE & journal_mode pragma observability
 *   4. Shared-cache attribution (shared_cache:true + conn_ambiguous:true)
 *   5. SQLITE_BUSY_SNAPSHOT automatic wal_peek evidence on WAL_WRITE unlock
 */

#include "lockscope.h"
#include "sqlite3.h"

#include <assert.h>
#include <dirent.h>
#include <inttypes.h>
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

static void find_jsonl(const char *rundir, char *out, size_t cap) {
    out[0] = '\0';
    DIR *d = opendir(rundir);
    assert(d != NULL);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "proc-", 5) == 0 && strstr(de->d_name, ".jsonl")) {
            snprintf(out, cap, "%s/%s", rundir, de->d_name);
            break;
        }
    }
    closedir(d);
    assert(out[0] != '\0');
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

static uint32_t parse_u32_field(const char *line, const char *key) {
    const char *p = strstr(line, key);
    if (!p) return 0;
    p += strlen(key);
    return (uint32_t)strtoul(p, NULL, 10);
}

int main(void) {
    char dir[] = "/tmp/ls_rem_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    setenv("LOCKSCOPE_MODE", "record", 1);
    setenv("LOCKSCOPE_DIR", dir, 1);
    setenv("LOCKSCOPE_RUN_ID", "rem1", 1);
    setenv("LOCKSCOPE_WAL_PEEK", "1", 1);
    setenv("LOCKSCOPE_FLUSH_MS", "2", 1);

    assert(lockscope_install(NULL, 1) == SQLITE_OK);

    /* ========================================================================
     * 1. ATTACH DATABASE handle correlation (unquoted & quoted alias)
     * ======================================================================== */
    char main_db[512], aux_db[512], aux2_db[512];
    snprintf(main_db, sizeof(main_db), "%s/main.db", dir);
    snprintf(aux_db, sizeof(aux_db), "%s/aux.db", dir);
    snprintf(aux2_db, sizeof(aux2_db), "%s/aux2.db", dir);

    sqlite3 *db_attach = NULL;
    assert(sqlite3_open(main_db, &db_attach) == SQLITE_OK);
    uint32_t attach_conn_no = lockscope_conn_id(db_attach);
    assert(attach_conn_no > 0);

    exec_ok(db_attach, "CREATE TABLE m(x INT);");

    char sql[1024];
    snprintf(sql, sizeof(sql), "ATTACH DATABASE '%s' AS aux;", aux_db);
    exec_ok(db_attach, sql);
    exec_ok(db_attach, "CREATE TABLE aux.a(x INT);");
    exec_ok(db_attach, "INSERT INTO aux.a VALUES(10);");

    snprintf(sql, sizeof(sql), "ATTACH '%s' AS \"aux2\";", aux2_db);
    exec_ok(db_attach, sql);
    exec_ok(db_attach, "CREATE TABLE aux2.b(x INT);");
    exec_ok(db_attach, "INSERT INTO aux2.b VALUES(20);");

    assert(sqlite3_close(db_attach) == SQLITE_OK);

    /* ========================================================================
     * 2. sqlite3_trace_v2 callback replacement detection
     * ======================================================================== */
    char trace_db[512];
    snprintf(trace_db, sizeof(trace_db), "%s/trace.db", dir);

    sqlite3 *db_trace = NULL;
    assert(sqlite3_open(trace_db, &db_trace) == SQLITE_OK);
    uint32_t trace_conn_no = lockscope_conn_id(db_trace);
    assert(trace_conn_no > 0);
    exec_ok(db_trace, "CREATE TABLE tr(x INT);");

    /* Intentionally clobber LockScope's trace_v2 callback */
    sqlite3_trace_v2(db_trace, 0, NULL, NULL);

    /* Run enough statements to trigger >= 8 lock calls without trace_v2 */
    for (int i = 0; i < 10; i++) {
        snprintf(sql, sizeof(sql), "INSERT INTO tr VALUES(%d);", i);
        exec_ok(db_trace, sql);
    }
    assert(sqlite3_close(db_trace) == SQLITE_OK);

    /* ========================================================================
     * 3. WAL locking_mode=EXCLUSIVE observability
     * ======================================================================== */
    char excl_db[512];
    snprintf(excl_db, sizeof(excl_db), "%s/excl.db", dir);

    sqlite3 *db_excl = NULL;
    assert(sqlite3_open(excl_db, &db_excl) == SQLITE_OK);
    exec_ok(db_excl, "PRAGMA journal_mode=WAL;");
    exec_ok(db_excl, "PRAGMA locking_mode=EXCLUSIVE;");
    exec_ok(db_excl, "CREATE TABLE ex(x INT);");
    exec_ok(db_excl, "INSERT INTO ex VALUES(1);");
    assert(sqlite3_close(db_excl) == SQLITE_OK);

    /* ========================================================================
     * 4. Shared-cache attribution
     * ======================================================================== */
    char sc_db[512];
    snprintf(sc_db, sizeof(sc_db), "%s/shared.db", dir);

    sqlite3 *sc1 = NULL, *sc2 = NULL;
    int sc_flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_SHAREDCACHE;
    assert(sqlite3_open_v2(sc_db, &sc1, sc_flags, NULL) == SQLITE_OK);
    exec_ok(sc1, "CREATE TABLE sc(x INT);");
    assert(sqlite3_open_v2(sc_db, &sc2, sc_flags, NULL) == SQLITE_OK);
    exec_ok(sc2, "SELECT count(*) FROM sc;");
    exec_ok(sc1, "INSERT INTO sc VALUES(1);");
    exec_ok(sc2, "INSERT INTO sc VALUES(2);");
    assert(sqlite3_close(sc2) == SQLITE_OK);
    assert(sqlite3_close(sc1) == SQLITE_OK);

    /* ========================================================================
     * 5. SQLITE_BUSY_SNAPSHOT automatic wal_peek evidence
     * ======================================================================== */
    char snap_db[512];
    snprintf(snap_db, sizeof(snap_db), "%s/snap.db", dir);

    sqlite3 *sn1 = NULL, *sn2 = NULL;
    assert(sqlite3_open(snap_db, &sn1) == SQLITE_OK);
    assert(sqlite3_open(snap_db, &sn2) == SQLITE_OK);
    uint32_t sn2_conn_no = lockscope_conn_id(sn2);
    assert(sn2_conn_no > 0);

    exec_ok(sn1, "PRAGMA journal_mode=WAL;");
    exec_ok(sn1, "CREATE TABLE sn(x INT);");
    exec_ok(sn1, "INSERT INTO sn VALUES(1);");

    /* sn1 starts a deferred read transaction (holds READ(k) snapshot) */
    exec_ok(sn1, "BEGIN;");
    sqlite3_stmt *rs = NULL;
    assert(sqlite3_prepare_v2(sn1, "SELECT x FROM sn;", -1, &rs, NULL) == SQLITE_OK);
    assert(sqlite3_step(rs) == SQLITE_ROW);
    sqlite3_finalize(rs);

    /* sn2 commits a write while sn1 holds the old snapshot -> advances mx_frame/i_change */
    exec_ok(sn2, "BEGIN IMMEDIATE;");
    exec_ok(sn2, "INSERT INTO sn VALUES(2);");
    exec_ok(sn2, "COMMIT;");

    /* sn1 tries to upgrade to write -> SQLITE_BUSY_SNAPSHOT (517) */
    int rc_snap = sqlite3_exec(sn1, "INSERT INTO sn VALUES(3);", NULL, NULL, NULL);
    assert(rc_snap == SQLITE_BUSY);
    assert(sqlite3_extended_errcode(sn1) == SQLITE_BUSY_SNAPSHOT);
    exec_ok(sn1, "ROLLBACK;");

    assert(sqlite3_close(sn1) == SQLITE_OK);
    assert(sqlite3_close(sn2) == SQLITE_OK);

    lockscope_shutdown();

    /* ========================================================================
     * Verify JSONL trace for all 5 remediations
     * ======================================================================== */
    char rundir[540];
    snprintf(rundir, sizeof(rundir), "%s/rem1", dir);
    char jsonl[1024];
    find_jsonl(rundir, jsonl, sizeof(jsonl));

    FILE *f = fopen(jsonl, "r");
    assert(f != NULL);

    uint32_t attach_file_nos[4] = {0};
    int attach_bind_count = 0;
    int attach_lock_with_conn = 0;
    int trace_replaced_note = 0;
    int pragma_locking_excl = 0;
    int pragma_journal_wal = 0;
    int shared_cache_bind = 0;
    int lock_conn_ambiguous = 0;
    int sn2_wal_peeks = 0;
    uint32_t sn2_min_mx = 0xFFFFFFFFu, sn2_max_mx = 0;

    char line[4096];
    while (fgets(line, sizeof(line), f)) {
        /* 1. ATTACH conn_bind & lock attribution */
        if (strstr(line, "\"t\":\"conn_bind\"") && strstr(line, "\"via\":\"attach\"")) {
            uint32_t cno = parse_u32_field(line, "\"conn_no\":");
            uint32_t fno = parse_u32_field(line, "\"file_no\":");
            if (cno == attach_conn_no && fno > 0) {
                if (attach_bind_count < 4) attach_file_nos[attach_bind_count] = fno;
                attach_bind_count++;
            }
        }
        if (strstr(line, "\"t\":\"lock\"") && attach_bind_count > 0) {
            uint32_t fno = parse_u32_field(line, "\"file_no\":");
            uint32_t cno = parse_u32_field(line, "\"conn_no\":");
            for (int i = 0; i < attach_bind_count && i < 4; i++) {
                if (fno == attach_file_nos[i]) {
                    assert(cno == attach_conn_no);
                    attach_lock_with_conn++;
                }
            }
        }

        /* 2. trace_v2 replacement warning */
        if (strstr(line, "\"t\":\"app_note\"") &&
            strstr(line, "\"text\":\"trace_v2_replaced_suspected\"")) {
            uint32_t cno = parse_u32_field(line, "\"conn_no\":");
            if (cno == trace_conn_no) {
                trace_replaced_note++;
            }
        }

        /* 3. PRAGMA locking_mode=exclusive & journal_mode=wal */
        if (strstr(line, "\"t\":\"pragma\"")) {
            if (strstr(line, "\"name\":\"locking_mode\"") &&
                strstr(line, "\"arg\":\"exclusive\"")) {
                pragma_locking_excl++;
            }
            if (strstr(line, "\"name\":\"journal_mode\"") &&
                strstr(line, "\"arg\":\"wal\"")) {
                pragma_journal_wal++;
            }
        }

        /* 4. Shared-cache bind & ambiguous lock */
        if (strstr(line, "\"t\":\"conn_bind\"") && strstr(line, "\"shared_cache\":true")) {
            shared_cache_bind++;
        }
        if ((strstr(line, "\"t\":\"lock\"") || strstr(line, "\"t\":\"shm_lock\"")) &&
            strstr(line, "\"conn_ambiguous\":true") &&
            strstr(line, "\"conn_no\":0")) {
            lock_conn_ambiguous++;
        }

        /* 5. Automatic wal_peek evidence on sn2 commit (mx_frame advances) */
        if (strstr(line, "\"t\":\"wal_peek\"")) {
            uint32_t cno = parse_u32_field(line, "\"conn_no\":");
            if (cno == sn2_conn_no) {
                uint32_t mx = parse_u32_field(line, "\"mx_frame\":");
                if (mx < sn2_min_mx) sn2_min_mx = mx;
                if (mx > sn2_max_mx) sn2_max_mx = mx;
                sn2_wal_peeks++;
            }
        }
    }
    fclose(f);

    /* Assert all 5 remediations */
    assert(attach_bind_count >= 2);       /* both unquoted aux and quoted "aux2" */
    assert(attach_lock_with_conn > 0);    /* locks on attached DBs carry exact conn_no */
    assert(trace_replaced_note == 1);     /* emitted once when locks_without_trace hit 8 */
    assert(pragma_locking_excl > 0);      /* locking_mode=exclusive captured */
    assert(pragma_journal_wal > 0);       /* journal_mode=wal captured */
    assert(shared_cache_bind > 0);        /* shared_cache:true on 2nd conn bind */
    assert(lock_conn_ambiguous > 0);      /* conn_ambiguous:true on shared-cache locks */
    assert(sn2_wal_peeks >= 2);           /* wal_peek before AND after WAL_WRITE unlock */
    assert(sn2_max_mx > sn2_min_mx);      /* post-commit mx_frame increase captured! */

    /* Extra sanity check */
    assert(file_contains(jsonl, "\"t\":\"proc_end\""));

    printf("t_remediations PASS (attach_binds=%d attach_locks=%d trace_warn=%d "
           "pragma_excl=%d sc_binds=%d sc_ambig=%d sn2_peeks=%d mx=%u->%u)\n",
           attach_bind_count, attach_lock_with_conn, trace_replaced_note,
           pragma_locking_excl, shared_cache_bind, lock_conn_ambiguous,
           sn2_wal_peeks, sn2_min_mx, sn2_max_mx);
    return 0;
}
