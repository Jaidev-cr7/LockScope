# LockScope — Prior Art & Source-Verified Differentiation

*Task T0-02 — Source-code audit of existing SQLite lock/WAL diagnostic tools and SQLite's reference VFS shim. Every capability, limitation, license, and pass-through pattern below was verified directly against the cited source commits on 2026-12-29.*

---

## 1. Inspected Repositories, Commits, and Licenses

| Project | Repository / Source | Version / Commit SHA Inspected | Commit Date | License | Language / Runtime |
|---|---|---|---|---|---|
| **lockwho** | <https://github.com/hellpuffyt/lockwho> | `v0.1.0` — `7b2b20cf745d500846b365da8bf4149b59751d3e` | 2026-12-24 | MIT (`Copyright (c) 2026 Hellpuff`) | Python ≥ 3.10, zero runtime dependencies |
| **sqlite-wal-doctor** | <https://github.com/agentscope-ai-java/sqlite-wal-doctor> | `v0.1.0` — `54c79f203f3608b155f6feb3f4786b075fd26b31` | 2026-09-25 | MIT (`Copyright (c) 2026 sqlite-wal-doctor`) | Python ≥ 3.11, zero runtime dependencies |
| **SQLite `ext/misc/vfstrace.c`** | <https://github.com/sqlite/sqlite/blob/c63fc2d37671089c00635be875c221e76eb16591/ext/misc/vfstrace.c> | `c63fc2d37671089c00635be875c221e76eb16591` (Fossil `5054ab885a29...`) | 2026-11-30 | Public Domain (SQLite blessing) | C |
| **SQLite `tool/getlock.c`** | <https://github.com/sqlite/sqlite/blob/092e4bdb9119a1365a8919ef18d646cb5ab09ee0/tool/getlock.c> | `092e4bdb9119a1365a8919ef18d646cb5ab09ee0` (Fossil `0ab24b133e33...`) | 2011-04-22 | Public Domain | C |
| **SQLite `tool/showlocks.c`** | <https://github.com/sqlite/sqlite/blob/master/tool/showlocks.c> | `master` (inspected 2026-12-29) | — | Public Domain | C |

---

## 2. Source-Verified Capabilities vs. Limitations

### 2.1 `lockwho` (`hellpuffyt/lockwho`)

**Files inspected:** `pyproject.toml`, `LICENSE`, `src/lockwho/{__init__,cli,kernel,sqlite}.py`, `docs/{limits,locks}.md`.

**Verified capabilities:**
- **Cross-platform POSIX inspection:** Supports **Linux and macOS** (`sys.platform in ("linux", "darwin")`), not Linux-only.
- **Non-intrusive kernel queries:** Uses `fcntl(fd, F_GETLK)` first (`kernel.py:_query`) as a fast check, then enumerates all holders on Linux via `/proc/locks` (`POSIX` and `OFDLCK` entries) **plus** `/proc/<pid>/fd` + `/proc/<pid>/fdinfo/<fd>` (which resolves Open File Description locks that have no PID in `/proc/locks`, and works around btrfs/overlayfs device-number mismatches in `/proc/locks`). On macOS, enumerates PIDs via `proc_listallpids` + `F_GETLKPID` (66).
- **SQLite byte-range decoding (`sqlite.py`):**
  - Rollback journal: `PENDING` (`0x40000000`, 1), `RESERVED` (`0x40000001`, 1), `SHARED` / `EXCLUSIVE` (`0x40000002`, 510).
  - WAL `-shm`: `WAL-WRITE` (120, 1), `WAL-CHECKPOINT` (121, 1), `WAL-RECOVER` (122, 1), `WAL-READ` (123, 5).
  - Recognizes `{"WAL-WRITE", "WAL-CHECKPOINT"}` held by the same PID as a blocking checkpoint (`FULL`/`RESTART`/`TRUNCATE`).
  - Separately reports **idle WAL connections** (processes holding `SHARED` on the main `.db` file without active `-shm` transaction locks) in single-shot mode.
- **Watch mode (`--watch`, `--for`, `--interval` default 0.1 s):** Polls repeatedly, emits `seen` / `gone` / `held` events (human-readable or JSONL with `--json`), and computes conservative `held_at_least_s` from end-of-first-look to start-of-last-look.
- **Safety discipline:** Explicitly documents in `kernel.py` and `docs/limits.md` that it must never be imported/called inside a process that already has the SQLite database open, because `os.close(fd)` releases all POSIX locks held by that process on the inode.

**Verified limitations (confirmed in source and `docs/limits.md`):**
- **Process-level only:** POSIX locks are per-process; cannot distinguish connections or threads within the same process, and cannot see intra-process locks arbitrated by SQLite in user space (`SQLITE_LOCKED` / same-process `unixInodeInfo` mutexes).
- **Polling blindness:** Misses lock holds shorter than `--interval`, and can conflate rapid release+reacquire between polls into a single continuous hold. Single snapshots also query byte ranges sequentially, allowing torn snapshots across a fast transition.
- **Coarse WAL-READ granularity:** Collapses all 5 WAL read-mark slots (`123..127`) into one `"WAL-READ"` label; does not distinguish `READ0` (which never blocks checkpoints) from `READ1..4`, and does not read `WalIndexHdr` / `aReadMark[]` from `-shm`.
- **No waiters, no failures, no SQL, no root-cause analysis:** Explicitly ignores `->` waiting entries in `/proc/locks` (`len(fields) != 8` skips 9-field waiter lines in `parse_proc_lock`), records no failed `SQLITE_BUSY` / `SQLITE_BUSY_SNAPSHOT` attempts, has no waiter→holder edges, no wait durations, and no SQL statement context.

---

### 2.2 `sqlite-wal-doctor` (`agentscope-ai-java/sqlite-wal-doctor`)

**Files inspected:** `pyproject.toml`, `LICENSE`, `src/sqlite_wal_doctor/{__init__,_pragmas,check,cli,findings,inspect}.py`.

**Verified capabilities:**
- **Two distinct entry points (both zero-dependency Python):**
  1. **CLI / File inspector (`sqlite-wal-doctor <db>`, `inspect_file(path)`):** Opens the database file with a throwaway `sqlite3.connect(path)` (read-write so WAL recovery can attach `-shm` if needed), reads **only file-persisted properties** (`journal_mode`, `page_size`) plus on-disk sizes of `.db`, `-wal`, and `-shm`. Emits `not-wal-mode` (`INFO`) and `wal-unusually-large` (`WARNING` when `wal_size > 3 * page_size * 1000`). Supports `--json` and CI exit codes via `--fail-on {warning,critical,never}`.
  2. **Programmatic live-connection checker (`check_connection(conn)`, `assert_sane(conn)`):** Designed as a CI/unit-test gate against an application's own open `sqlite3.Connection`. Evaluates **session-level pragmas** that SQLite does not persist on disk:
     - `busy-timeout-zero` (`WARNING`) when `PRAGMA busy_timeout == 0`
     - `synchronous-off-in-wal` (`CRITICAL`) when `journal_mode == 'wal'` and `synchronous == 0`
     - `synchronous-full-in-wal` (`INFO`) when `journal_mode == 'wal'` and `synchronous == 2`
     - `autocheckpoint-disabled` (`WARNING`) when `journal_mode == 'wal'` and `wal_autocheckpoint <= 0`
- **Tradeoff-aware remediation:** Every `Finding` pairs a literal `PRAGMA` `fix` with an explicit `tradeoff` explanation.
- **Empirical example script (`examples/measure.py`):** A standalone demonstration script reproducing the four failure modes on temporary databases; *not* the runtime checker itself.

**Verified limitations:**
- **Configuration auditor, not a runtime lock tracer:** Does not intercept VFS calls, does not inspect `/proc/locks` or `fcntl`, and does not observe live lock contention or attribute `SQLITE_BUSY` to any process, connection, or SQL statement.
- **Heuristic-only checkpoint starvation check:** Infers possible checkpoint starvation solely from `-wal` file size exceeding `3 × page_size × 1000` bytes (assuming SQLite's compiled-in default `wal_autocheckpoint=1000`), which the code itself notes can false-positive if the application intentionally raised `wal_autocheckpoint`.
- **Single-language (Python `sqlite3.Connection`) for live pragma checks:** `check_connection()` requires an in-process Python `sqlite3.Connection`.

---

### 2.3 SQLite `ext/misc/vfstrace.c`, `tool/getlock.c`, and `tool/showlocks.c`

**Verified capabilities:**
- **`ext/misc/vfstrace.c`** (formerly referenced in comments as `test_vfstrace.c`; lives at `ext/misc/vfstrace.c`, *not* `tool/vfstrace.c`): Reference C VFS shim that wraps all `sqlite3_vfs` (v1–v3) and `sqlite3_io_methods` (v1–v3) methods, decodes lock names (`NONE..EXCLUSIVE`), `xShmLock` slot names (`WRITE`, `CKPT`, `RECOVER`, `READ0..4`) and flags, `xSync` flags, `xFileControl` opcodes, and error codes. Supports runtime filtering via `PRAGMA vfstrace(...)`.
- **`tool/getlock.c`:** 134-line Unix C CLI utility. Opens a database (and `-shm` if byte 18 == 2) read-only and calls `fcntl(F_GETLK)` on SQLite's rollback and WAL lock byte offsets, printing at most one PID per lock range (`EXCLUSIVE`, `PENDING`, `RESERVED`, `SHARED`, `WAL-RECOVERY`, `WAL-CHECKPOINT`, `WAL-WRITE`, `WAL-READ`).
- **`tool/showlocks.c`:** 99-line Unix C CLI utility. Recursively bisects `[0, 2147483647]` via `fcntl(F_GETLK)` to print all POSIX advisory locks on an arbitrary file.

**Verified limitations:**
- **`vfstrace.c`:** Synchronous unstructured text output (`sqlite3_vmprintf` + `xOut` callback on the hot path); **not thread-safe** (`vfstrace_info.bOn` is a shared non-atomic `u8` overwritten on every VFS call, causing data races under concurrent threads); allocates a new `sqlite3_io_methods` via `sqlite3_malloc64` on every `xOpen` without checking for allocation failure; no timestamps, no thread/process/connection identity, no SQL correlation, no lock-state replay or analysis; unregistering an in-use VFS is UB (use-after-free).
- **`getlock.c` / `showlocks.c`:** One-shot kernel snapshots only; `F_GETLK` returns only the first conflicting lock per query (missing multiple concurrent readers on the same byte range); no OFD lock resolution; no history, waiters, or SQL.

---

## 3. Corrections to `PROJECT_SPEC.md §2`

Auditing the actual source revealed the following inaccuracies or omissions in `PROJECT_SPEC.md §2` (to be kept in mind for docs/README):

1. **`sqlite-wal-doctor` description in §2 was inaccurate:** §2 described it as checking WAL configuration *"via measurement scripts on temp databases."* In reality, `examples/measure.py` is only a demo script. The actual tool provides two clean production APIs: `inspect_file(path)` / CLI (file-level inspection of persisted pragmas + `-wal`/`-shm` size heuristic) and `check_connection(conn)` / `assert_sane(conn)` (live-connection CI/test-suite gate for session pragmas `busy_timeout`, `synchronous`, `wal_autocheckpoint`).
2. **`lockwho` platform and capabilities understated in §2:** §2 omitted that `lockwho` supports **both Linux and macOS**, resolves **OFD locks** via `/proc/<pid>/fdinfo`, detects **blocking checkpoints** (`WAL-WRITE` + `WAL-CHECKPOINT` on one PID), and reports **idle WAL connections** separately in single-shot mode. Its real limits are process-only granularity, polling interval blindness, collapsed `WAL-READ` slots (no `READ0` vs `READ1..4` distinction and no `-shm` read-mark peek), and absence of waiter/failure/SQL/causal reconstruction.
3. **`vfstrace.c` path in §2:** §2 wrote `ext/misc/vfstrace.c / tool`. The canonical path in the SQLite repository is `ext/misc/vfstrace.c` (`tool/vfstrace.c` does not exist; `tool/` contains `getlock.c` and `showlocks.c`).

---

## 4. Exact Technical Differentiation of LockScope

LockScope occupies a distinct layer from both `lockwho` and `sqlite-wal-doctor` and is complementary to both:

| Dimension | `lockwho` | `sqlite-wal-doctor` | `vfstrace.c` | **LockScope** |
|---|---|---|---|---|
| **Primary job** | Live OS-level snapshot/poll of *which process* holds a lock right now | Static/CI audit of *WAL pragma configuration* and `-wal` size | Raw textual VFS call trace for debugging SQLite internals | Event-sourced **incident attribution & root-cause analysis** for instrumented apps |
| **Granularity** | Process (PID) | Database file or single Python connection | File handle (filename tail only) | **Process + Thread + Connection ID + Statement/SQL** |
| **Capture mechanism** | Kernel polling (`fcntl(F_GETLK)`, `/proc/locks`, `fdinfo`) | `PRAGMA` queries + `os.path.getsize` | Synchronous VFS shim (`fputs`) | Non-blocking VFS shim + lock-free MPSC ring + `sqlite3_trace_v2` + optional Linux `/proc/locks` & eBPF for uninstrumented external holders |
| **Intra-process contention** | Invisible (POSIX locks are per-process) | Not observed | Raw calls only (not thread-safe) | Fully attributed per connection and thread |
| **Short-lived & failed locks** | Missed if shorter than poll interval; waiters ignored | Not observed | Logged as unstructured text | Every `xLock`/`xShmLock` call bracketed by `[t_start, t_end]` monotonic intervals, including `SQLITE_BUSY` failures and retries |
| **WAL checkpoint analysis** | Detects `WAL-WRITE`+`WAL-CHECKPOINT` and generic `WAL-READ` | Heuristic `-wal` size > 3× default threshold | Logs raw `xShmLock` slot names | Full `WRITE`/`CKPT`/`RECOVER`/`READ0..4` state machine + `-shm` `WalIndexHdr`/`aReadMark[]` peek |
| **Cross-process causality** | Instantaneous PID list only | N/A | Single-process text stream | K-way interval merge on `CLOCK_MONOTONIC`, reconstructed waiter→holder graph, cycles, root blockers |
| **Root-cause & honesty** | Describes what each held lock blocks | Flags misconfigured pragmas with tradeoffs | None | Classifies 5 root causes + `unknown` with explicit **observed facts vs. inferences**, certainty level, and drop/blind-window accounting |
| **Zero-instrumentation external processes** | **Yes** (works on any unmodified process) | **Yes** for file-level `inspect_file` | No | **Partial** — external uninstrumented holders are detected via `/proc/locks` (process-level) or optional eBPF, never overclaimed as connection-level |

**Defensible positioning (no overclaiming):**
- LockScope does **not** replace `lockwho` for ad-hoc, zero-instrumentation triage of an already-wedged production process (where the shim was not loaded beforehand).
- LockScope does **not** replace `sqlite-wal-doctor` as a lightweight CI pragma linter.
- LockScope's specific contribution is an **event-sourced, connection- and SQL-attributed, replayable model of SQLite's VFS lock protocol (rollback + WAL shm slots) with cross-process monotonic-interval merging, blocking-graph reconstruction, and evidence-labelled root-cause classification**, validated against a ground-truth scenario harness.

---

## 5. Key VFS Pass-Through Patterns Verified from `ext/misc/vfstrace.c`

The following patterns from `ext/misc/vfstrace.c` (`c63fc2d37671089c00635be875c221e76eb16591`) must be preserved—and where noted, hardened—in LockScope's `core/vfs.c` and `core/io.c`:

### 5.1 `sqlite3_vfs` Registration and `iVersion`
- Look up the underlying VFS via `sqlite3_vfs_find(zOldVfsName)` (`NULL` = default VFS); return `SQLITE_NOTFOUND` if absent.
- Copy `mxPathname = pRoot->mxPathname`.
- **Version clamping:** `vfstrace.c` sets `pNew->iVersion = pRoot->iVersion`. LockScope must clamp `pNew->iVersion = (pRoot->iVersion > 3) ? 3 : pRoot->iVersion` so a future SQLite `iVersion >= 4` does not cause SQLite to invoke uninitialized function pointers.
- **Conditional optional VFS methods:** Mirror `NULL`-ness of optional methods from `pRoot`:
  - v1 optional: `xDlOpen`, `xDlError`, `xDlSym`, `xDlClose`, `xGetLastError`
  - v2 (`iVersion >= 2`): `xCurrentTimeInt64`
  - v3 (`iVersion >= 3`): `xSetSystemCall`, `xGetSystemCall`, `xNextSystemCall`
  - Never expose a non-NULL wrapper for a method whose underlying `pRoot->x*` is `NULL`.

### 5.2 `szOsFile` and Embedded Underlying `sqlite3_file`
- `vfstrace_file` embeds `sqlite3_file base;` as its **first struct member** (so `sqlite3_file*` casts safely to `vfstrace_file*`), followed by shim metadata, with the real underlying `sqlite3_file` placed immediately after (`p->pReal = (sqlite3_file *)&p[1]`).
- `pNew->szOsFile = pRoot->szOsFile + sizeof(vfstrace_file)`.
- **Alignment hardening for LockScope:** Round `sizeof(ls_file)` up to `alignof(max_align_t)` (or 16 bytes) when computing `szOsFile` and the offset of `pReal`, ensuring the underlying `unixFile` struct is always properly aligned regardless of shim field additions.

### 5.3 `xOpen` Failure Contract (`pMethods = NULL`) and `xClose`
- `vfstraceOpen` forwards `pRoot->xOpen(pRoot, zName, p->pReal, flags, pOutFlags)` and inspects `p->pReal->pMethods` (**not** just `rc == SQLITE_OK`).
- **Critical SQLite invariant:**
  - If `p->pReal->pMethods == NULL` (typical on `xOpen` failure), `pFile->pMethods` **must** remain `NULL` so SQLite does not call `xClose` on an unopened handle. LockScope must explicitly initialize `pFile->pMethods = NULL` *before* calling `pRoot->xOpen` (rather than assuming SQLite pre-zeroed `pFile`).
  - If `p->pReal->pMethods != NULL` (even when `rc != SQLITE_OK`, which SQLite permits), `pFile->pMethods` **must** be set to the wrapper `sqlite3_io_methods` so SQLite's subsequent `xClose` call is forwarded to `pReal->pMethods->xClose`.
- In `xClose`, always forward `p->pReal->pMethods->xClose(p->pReal)` and return its `rc` verbatim; clear `p->base.pMethods = NULL` on completion.
- **Avoid per-open heap allocation:** Unlike `vfstrace.c` (which `sqlite3_malloc64`s a `sqlite3_io_methods` on every `xOpen` and frees it on `xClose`), LockScope uses static `const sqlite3_io_methods` tables (covering v1, v2 with/without shm, and v3 with/without shm/fetch) to eliminate allocation overhead and OOM failure modes in `xOpen`.

### 5.4 `sqlite3_io_methods` Version, `xShm*`, and `xFetch`/`xUnfetch`
- Mirror `pSub->iVersion` (clamped to `<= 3`) and mirror `NULL`-ness of optional v2/v3 methods:
  - `iVersion >= 2`: `xShmMap`, `xShmLock`, `xShmBarrier`, `xShmUnmap` — only non-NULL if `pSub->xShm* != NULL`. SQLite checks `pMethods->xShmMap != NULL` to decide whether WAL mode is supported; exposing non-NULL shm wrappers over a VFS without shm breaks that check.
  - `iVersion >= 3`: `xFetch`, `xUnfetch` — only non-NULL if `pSub->xFetch != NULL` / `pSub->xUnfetch != NULL`.
- `xShmLock(pFile, ofst, n, flags)`: `ofst` 0..7 correspond to `WRITE`, `CKPT`, `RECOVER`, `READ0`..`READ4`; `n` may be > 1 (e.g., acquiring multiple read-mark slots during checkpoint/recovery). Forward all arguments and return `rc` verbatim.
- `xShmMap(pFile, iRegion, szRegion, isWrite, pp)`: Forward verbatim; `*pp` receives the mapped `-shm` region pointer (which LockScope can retain for `iRegion == 0` WAL-index peeking, and must invalidate before/during `xShmUnmap`).
- `xShmBarrier(pFile)`: `void` return; forward verbatim.
- `xShmUnmap(pFile, delFlag)`: Forward verbatim; return `rc` verbatim.

### 5.5 `xFileControl` Pass-Through
- Forward every `op` and `pArg` verbatim to `p->pReal->pMethods->xFileControl(p->pReal, op, pArg)` and return `rc` unchanged, **except** for shim-specific post-processing:
  - **`SQLITE_FCNTL_VFSNAME`:** After forwarding returns `SQLITE_OK`, prepend the shim name using `sqlite3_mprintf("lockscope/%z", *(char**)pArg)` (the `%z` format frees the underlying VFS's allocated string and replaces `*pArg` with the combined chain).
  - **`SQLITE_FCNTL_PRAGMA`:** `pArg` is `char **a` (`a[1]` = pragma name, `a[2]` = optional value). LockScope can observe pragmas (e.g., `busy_timeout`, `journal_mode`, `wal_autocheckpoint`) and forward them untouched to the underlying VFS (which returns `SQLITE_NOTFOUND` so SQLite's core pragma handler runs).
  - **`SQLITE_FCNTL_FILE_POINTER`:** Handled by SQLite core *above* the VFS, returning the top-level `sqlite3_file*` (`ls_file*`), which LockScope's correlation layer uses to bind `sqlite3*` connections to `ls_file*` handles.
  - **`SQLITE_FCNTL_CKPT_START` / `SQLITE_FCNTL_CKPT_DONE`:** Confirmed present in SQLite's `xFileControl` opcode set (`vfstrace.c` lines 696–698) and useful as passive checkpoint boundary markers alongside `xShmLock`.

### 5.6 Thread-Safety & Lifecycle Pitfalls in `vfstrace.c` Not to Repeat
1. **No mutable shared toggle in VFS info:** `vfstrace.c` mutates `pInfo->bOn` on every VFS call without atomics — a data race under multithreading. LockScope must keep per-VFS config immutable or read via `_Atomic` loads.
2. **No synchronous I/O or `sqlite3_vmprintf` on VFS hot paths:** LockScope enqueues fixed-size binary events into a lock-free MPSC ring buffer and formats JSON on a dedicated flusher thread.
3. **VFS unregistration lifetime:** As documented in `vfstrace.c` (commit `c63fc2d37671089c00635be875c221e76eb16591`), calling `sqlite3_vfs_unregister` + `free` while any connection still holds open files on that VFS is UB (use-after-free). LockScope must never free its `sqlite3_vfs` struct while connections may still be alive (preferring static/process-lifetime storage for the registered VFS descriptor).
