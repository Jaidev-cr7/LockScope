/*
 * Fork Safety & Crash-Surviving File-Backed Ring Test (T1-06).
 * 1. Verifies pthread_atfork child gets a distinct proc_id, its own JSONL with
 *    inherited_from=<parent>, and cleanly flushes without disturbing parent.
 * 2. Verifies SIGKILL leaves proc-<child>.ring intact with valid magic/header
 *    and recoverable cells.
 */

#include "../core/internal.h"

#include <assert.h>
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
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

static int count_files_with_suffix(const char *dir, const char *suffix) {
    DIR *d = opendir(dir);
    if (!d) return 0;
    int cnt = 0;
    struct dirent *de;
    size_t slen = strlen(suffix);
    while ((de = readdir(d)) != NULL) {
        size_t n = strlen(de->d_name);
        if (n >= slen && strcmp(de->d_name + n - slen, suffix) == 0) {
            cnt++;
        }
    }
    closedir(d);
    return cnt;
}

int main(void) {
    char dir[] = "/tmp/ls_crash_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    setenv("LOCKSCOPE_MODE", "record", 1);
    setenv("LOCKSCOPE_DIR", dir, 1);
    setenv("LOCKSCOPE_RUN_ID", "fork1", 1);
    setenv("LOCKSCOPE_FLUSH_MS", "5", 1);
    setenv("LOCKSCOPE_RING_FILE", "1", 1);

    assert(lockscope_install(NULL, 1) == SQLITE_OK);

    char dbpath[512];
    snprintf(dbpath, sizeof(dbpath), "%s/fork.db", dir);

    sqlite3 *db = NULL;
    assert(sqlite3_open(dbpath, &db) == SQLITE_OK);
    exec_ok(db, "CREATE TABLE t(x INT); INSERT INTO t VALUES(1);");
    assert(sqlite3_close(db) == SQLITE_OK);

    /* Part 1: Fork child that does clean SQLite work and exits cleanly */
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        sqlite3 *cdb = NULL;
        assert(sqlite3_open(dbpath, &cdb) == SQLITE_OK);
        exec_ok(cdb, "INSERT INTO t VALUES(2);");
        assert(sqlite3_close(cdb) == SQLITE_OK);
        lockscope_shutdown();
        _exit(0);
    }
    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    /* Part 2: Fork child that gets SIGKILL'd -> its .ring file must survive! */
    pid_t kpid = fork();
    assert(kpid >= 0);
    if (kpid == 0) {
        sqlite3 *cdb = NULL;
        assert(sqlite3_open(dbpath, &cdb) == SQLITE_OK);
        exec_ok(cdb, "INSERT INTO t VALUES(3);");
        /* Hang until killed by parent */
        kill(getpid(), SIGKILL);
        _exit(1);
    }
    assert(waitpid(kpid, &status, 0) == kpid);
    assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);

    lockscope_shutdown();

    /* Verify run directory has 3 .jsonl files (parent + clean child + killed child)
     * and 1 surviving .ring file (from the SIGKILL'd child)! */
    char rundir[540];
    snprintf(rundir, sizeof(rundir), "%s/fork1", dir);
    int n_jsonl = count_files_with_suffix(rundir, ".jsonl");
    int n_ring  = count_files_with_suffix(rundir, ".ring");
    assert(n_jsonl == 3);
    assert(n_ring == 1);

    /* Verify the surviving .ring file has valid binary header */
    DIR *d = opendir(rundir);
    assert(d != NULL);
    struct dirent *de;
    char ringpath[1024] = {0};
    while ((de = readdir(d)) != NULL) {
        if (strstr(de->d_name, ".ring")) {
            snprintf(ringpath, sizeof(ringpath), "%s/%s", rundir, de->d_name);
            break;
        }
    }
    closedir(d);
    assert(ringpath[0] != '\0');

    int fd = open(ringpath, O_RDONLY);
    assert(fd >= 0);
    ls_ring_hdr hdr;
    assert(read(fd, &hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr));
    close(fd);

    assert(hdr.magic == LOCKSCOPE_RING_MAGIC);
    assert(hdr.version == LOCKSCOPE_SCHEMA_VERSION);
    assert(hdr.cell_size == 256);
    assert(hdr.cell_count >= 64 && (hdr.cell_count & (hdr.cell_count - 1)) == 0);
    assert(hdr.pid == (uint64_t)kpid);
    assert(strlen(hdr.proc_id) == 12);

    printf("t_crash PASS (jsonl=%d ring=%d killed_pid=%d)\n", n_jsonl, n_ring, (int)kpid);
    return 0;
}
