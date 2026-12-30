/*
 * LockScope Loadable Extension Entry Point & Public Lifecycle API (T1-07, T2-03).
 *
 * Dual build support:
 *   - Loadable extension (build/liblockscope.so): defines SQLITE_EXTENSION_INIT1,
 *     initializes sqlite3_api via SQLITE_EXTENSION_INIT2(pApi), and returns
 *     SQLITE_OK_LOAD_PERMANENTLY so SQLite does not dlclose the VFS/auto-ext.
 *   - Static library (build/liblockscope_static.a with -DLOCKSCOPE_STATIC=1):
 *     links directly against SQLite symbols in sqlite3.o.
 */

#include "internal.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef LOCKSCOPE_STATIC
SQLITE_EXTENSION_INIT1
#endif

ls_config g_ls_cfg;

static uint32_t env_u32(const char *name, uint32_t defval) {
    const char *v = getenv(name);
    if (!v || !v[0]) return defval;
    while (*v && isspace((unsigned char)*v)) v++;
    if (!*v || *v == '-') return defval;
    errno = 0;
    char *end = NULL;
    unsigned long x = strtoul(v, &end, 10);
    if (end == v || errno == ERANGE || x > UINT32_MAX) return defval;
    while (*end && isspace((unsigned char)*end)) end++;
    if (*end != '\0') return defval;
    return (uint32_t)x;
}

static int is_safe_run_id(const char *s) {
    if (!s || !s[0]) return 0;
    if (strcmp(s, ".") == 0 || strcmp(s, "..") == 0) return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '/' || *p == '\\') return 0;
        if (!(isalnum(*p) || *p == '.' || *p == '_' || *p == '-')) return 0;
    }
    return 1;
}

void ls_config_load_env(void) {
    memset(&g_ls_cfg, 0, sizeof(g_ls_cfg));

    const char *mode = getenv(LS_ENV_MODE);
    if (!mode || !mode[0] || strcmp(mode, "record") == 0) {
        g_ls_cfg.mode = LS_MODE_RECORD;
    } else if (strcmp(mode, "passthrough") == 0) {
        g_ls_cfg.mode = LS_MODE_PASSTHROUGH;
    } else if (strcmp(mode, "off") == 0) {
        g_ls_cfg.mode = LS_MODE_OFF;
    } else {
        g_ls_cfg.mode = LS_MODE_RECORD;
    }

    const char *dir = getenv(LS_ENV_DIR);
    snprintf(g_ls_cfg.dir, sizeof(g_ls_cfg.dir), "%s",
             (dir && dir[0]) ? dir : "./lockscope-traces");

    const char *run_id = getenv(LS_ENV_RUN_ID);
    if (is_safe_run_id(run_id)) {
        snprintf(g_ls_cfg.run_id, sizeof(g_ls_cfg.run_id), "%s", run_id);
    }

    g_ls_cfg.ring_cells  = env_u32(LS_ENV_RING_CELLS, LS_DEFAULT_RING_CELLS);
    g_ls_cfg.flush_ms    = env_u32(LS_ENV_FLUSH_MS, 5);
    g_ls_cfg.sql_max     = env_u32(LS_ENV_SQL_MAX, 192);
    g_ls_cfg.redact_sql  = (int)env_u32(LS_ENV_REDACT_SQL, 0);
    g_ls_cfg.wal_peek    = (int)env_u32(LS_ENV_WAL_PEEK, 1);
    g_ls_cfg.default_vfs = (int)env_u32(LS_ENV_DEFAULT_VFS, 0);
    g_ls_cfg.ring_file   = (int)env_u32(LS_ENV_RING_FILE, 1);
    g_ls_cfg.lock_only   = (int)env_u32(LS_ENV_LOCK_ONLY, 0);

    const char *base = getenv(LS_ENV_BASE_VFS);
    if (base && base[0]) {
        snprintf(g_ls_cfg.base_vfs, sizeof(g_ls_cfg.base_vfs), "%s", base);
    }
}

int lockscope_install(const char *base_vfs_name, int make_default) {
#ifndef LOCKSCOPE_STATIC
    if (!sqlite3_api) return SQLITE_MISUSE;
#endif
    ls_config_load_env();

    if (g_ls_cfg.mode == LS_MODE_OFF) {
        return SQLITE_OK;
    }

    int def = make_default || g_ls_cfg.default_vfs;
    const char *resolved_base = "unix";
    int rc = ls_vfs_register(base_vfs_name, def, &resolved_base);
    if (rc != SQLITE_OK) return rc;

    if (g_ls_cfg.mode == LS_MODE_RECORD) {
        if (ls_recorder_init(resolved_base, NULL) == 0) {
            rc = ls_correlate_install_auto_ext();
            if (rc != SQLITE_OK) return rc;
        }
        /* If ls_recorder_init fails (e.g. unwritable LOCKSCOPE_DIR),
         * degrade gracefully to pass-through so SQLite never fails. */
    }

    return SQLITE_OK;
}

void lockscope_flush(void) {
    ls_recorder_flush();
}

void lockscope_get_stats(ls_stats *out) {
    ls_recorder_get_stats(out);
}

void lockscope_shutdown(void) {
    ls_recorder_shutdown("shutdown");
}

/* ============================================================================
 * SQLite Loadable Extension Entry Point
 * ============================================================================ */

#ifdef _WIN32
__declspec(dllexport)
#else
__attribute__((visibility("default")))
#endif
int sqlite3_lockscope_init(sqlite3 *db, char **pzErrMsg,
                           const sqlite3_api_routines *pApi) {
    (void)pzErrMsg;
#ifndef LOCKSCOPE_STATIC
    SQLITE_EXTENSION_INIT2(pApi);
#else
    (void)pApi;
#endif

    ls_config_load_env();
    if (g_ls_cfg.mode == LS_MODE_OFF) {
        return SQLITE_OK;
    }

    int rc = lockscope_install(NULL, g_ls_cfg.default_vfs);
    if (rc != SQLITE_OK) {
        return rc;
    }

    /* Also attach SQL functions/trace to the bootstrap connection if recording */
    if (db && g_ls_cfg.mode == LS_MODE_RECORD) {
        ls_correlate_bind_existing_db(db);
    }

    return SQLITE_OK_LOAD_PERMANENTLY;
}
