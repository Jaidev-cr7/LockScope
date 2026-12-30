# LockScope — Architecture

Facts below marked **[src]** were verified against the SQLite 3.55.0 amalgamation downloaded during planning (line numbers refer to `sqlite3.c` of that release); items marked **[verify]** are design assumptions that a Day-1 spike (`T0-04`) must confirm before dependent work proceeds.

## 1. High-level architecture

```mermaid
flowchart LR
  subgraph APP1["Instrumented process A (C / Python / Java)"]
    A_APP["application threads"] --> A_SQLITE["host SQLite engine"]
    A_SQLITE -->|"xLock/xUnlock/xShm*/xSleep/..."| A_SHIM["liblockscope.so<br/>VFS shim + correlation"]
    A_SQLITE -->|"sqlite3_trace_v2 STMT/PROFILE/CLOSE"| A_SHIM
    A_SHIM -->|"forward unchanged"| A_BASE["base VFS (unix)"]
    A_SHIM -->|"lock-free enqueue"| A_RING[("bounded ring<br/>mmap file")]
    A_RING --> A_FLUSH["flusher thread"]
  end
  subgraph APP2["Instrumented process B"]
    B_ALL["same structure"]
  end
  subgraph EXT["Uninstrumented process C"]
    C_APP["any SQLite user"]
  end
  A_FLUSH --> LOGA[/"proc-A.jsonl"/]
  B_ALL --> LOGB[/"proc-B.jsonl"/]
  C_APP -. "fcntl locks" .-> KERNEL["Linux kernel<br/>POSIX lock table"]
  A_BASE -. "fcntl locks" .-> KERNEL
  KERNEL --> PROCFS["/proc/locks, /proc/pid/fdinfo"]
  PROCFS --> SAMPLER["lockscope sample<br/>(+ flusher-triggered snapshots)"]
  SAMPLER --> OSLOG[/"os-sampler.jsonl"/]
  BPF["optional eBPF (bpftrace)"] -.-> EBPFLOG[/"ebpf.jsonl"/]
  KERNEL -.-> BPF
  LOGA & LOGB & OSLOG & EBPFLOG --> ANALYZER["lockscope analyzer (Python, stdlib only)<br/>ingest → merge → replay → waits → graph → classify"]
  ANALYZER --> CLI["CLI text reports"]
  ANALYZER --> JSONOUT[/"report.json"/]
  HARNESS["scenario harness"] --> GT[/"ground_truth.jsonl"/]
  GT --> EVAL["lockscope evaluate"]
  JSONOUT --> EVAL
```

**Hard boundary between C and Python = files.** The shim writes self-describing JSONL; the analyzer never links against C and never talks to a live process. This keeps the critical path (C) free of analysis logic and makes every trace archivable, diff-able and replayable.

No server, database, broker, or web component exists anywhere in the design.

## 2. Component architecture

| Component | Language | Responsibility | Depends on |
|---|---|---|---|
| `core/vfs.c` | C | `sqlite3_vfs` wrapper: all VFS methods, registration, base VFS selection | SQLite API |
| `core/io.c` | C | `sqlite3_file` wrapper + three static `sqlite3_io_methods` tables (v1, v2, v3); lock/shm interception | `vfs.c`, `recorder` |
| `core/recorder.c` | C | event ring, sequence numbers, drop accounting, flusher thread, `proc_start/end`, fork/exit handling | libc, pthreads |
| `core/jsonw.c` | C | allocation-free JSON line formatter with string escaping | — |
| `core/correlate.c` | C | connection registry, `sqlite3_auto_extension`, `sqlite3_trace_v2`, FILE_POINTER binding, SQL interning, SQL functions, TLS context | `io.c`, `recorder` |
| `core/walpeek.c` | C | read-only peek at WAL-index header/read-marks through the `xShmMap` pointer | `io.c` |
| `core/ext_init.c` | C | `sqlite3_lockscope_init` (loadable-extension entry), config from env | all |
| `analyzer/ingest.py, merge.py` | Python | parse/validate JSONL, process registry, gap detection, k-way merge | schema |
| `analyzer/state_rollback.py, state_wal.py` | Python | lock-state machines | model |
| `analyzer/waits.py, graph.py` | Python | wait intervals, holders, graph, roots, cycles | state |
| `analyzer/classify.py` | Python | cause rules, confidence | waits, graph |
| `analyzer/oslocks.py` | Python | `/proc/locks`, `fdinfo`, process metadata, sampler | procfs |
| `analyzer/report.py, cli.py` | Python | text + JSON output | all |
| `analyzer/evaluate.py` | Python | ground-truth scoring | harness output |
| `harness/` | C + Python | scenario workers, barriers, ground truth logger | shim |
| `integrations/python/`, `integrations/java/` | Py / Java | loaders, wrappers, examples | shim |
| `ebpf/` | bpftrace + Py | optional OS-level tracer and normaliser | root, BTF |

### 2.1 Where things are stored

```
$LOCKSCOPE_DIR/                      (default ./lockscope-traces)
  <run_id>/                          run_id = UTC timestamp + 4 hex, or LOCKSCOPE_RUN_ID
    manifest.json                    written by `lockscope run` / harness (db paths, config, host facts)
    proc-<proc_id>.jsonl             one per instrumented process (append-only, O_APPEND)
    proc-<proc_id>.ring              file-backed event ring (crash recovery); deleted on clean exit
    os-sampler.jsonl                 optional (`lockscope sample`)
    ebpf.jsonl                       optional
    ground_truth.jsonl               harness only; NEVER read by the analyzer proper, only by `evaluate`
    report.json                      analyzer output (optional, written by `analyze --out`)
```
`proc_id` = first 12 hex chars of `sha1(boot_id | pid | start_ticks)` — stable, collision-resistant, and unique across PID reuse (§9).

## 3. Data flow

```mermaid
flowchart TD
  E1["VFS call (xLock ...)"] --> T["timestamp t_start (CLOCK_MONOTONIC)"]
  T --> F["forward to base VFS, unchanged args"]
  F --> T2["timestamp t_end"]
  T2 --> C["fill 256-byte cell: ids, levels, rc, ctx"]
  C --> R{"ring slot free?"}
  R -- yes --> W["publish cell (release store)"]
  R -- no --> D["drop: atomic++ per class; seq already consumed → gap"]
  W --> FL["flusher: drain → format JSON → write(2) 64KB batches"]
  FL --> J[/"proc-*.jsonl"/]
  J --> I["ingest + schema validation"]
  I --> M["k-way merge by effective time"]
  M --> S["state replay (rollback + WAL)"]
  S --> WT["wait reconstruction"]
  WT --> G["blocking graph + roots + cycles"]
  G --> K["classification (facts / inferences / confidence)"]
  K --> O["text report | report.json"]
```

## 4. Execution flow — one blocked write

```mermaid
sequenceDiagram
  participant A as Conn A (proc 1)
  participant B as Conn B (proc 2)
  participant S as Shim (each proc)
  participant L as JSONL logs
  participant X as Analyzer
  A->>S: sqlite3_step("INSERT ...") → trace STMT
  S->>L: stmt_start(A)
  A->>S: xLock(RESERVED)
  S->>S: t_start; base xLock → OK; t_end
  S->>L: lock(A, RESERVED, rc=OK)
  B->>S: xLock(RESERVED)
  S->>L: lock(B, RESERVED, rc=BUSY)
  B->>S: xSleep(busy handler)
  S->>L: sleep(B, 2000us)
  B->>S: xLock(RESERVED) → BUSY (repeat)
  A->>S: xUnlock(SHARED)  (commit done)
  S->>L: unlock(A, → SHARED)
  B->>S: xLock(RESERVED) → OK
  S->>L: lock(B, RESERVED, rc=OK)
  L->>X: merged timeline
  X->>X: wait(B) = first BUSY → OK; holder at failure = A(RESERVED); cause by A's stmt history
```

## 5. SQLite lock semantics the design depends on

### 5.1 Rollback-journal mode (unix VFS, **[src]** `unixLock` @43783)
* `xLock(level)` is called by the pager with `SHARED`, `RESERVED` or `EXCLUSIVE`. **SQLite never explicitly requests PENDING** (assert @ `eFileLock!=PENDING_LOCK`); PENDING is an *intermediate* state the VFS enters while escalating to EXCLUSIVE.
* Bytes: `PENDING_BYTE=0x40000000`, `RESERVED_BYTE=+1`, `SHARED_FIRST=+2`, `SHARED_SIZE=510` **[src]** @16998-17004. `fcntl` lock mapping: SHARED = read-lock on the 510-byte range (after a transient PENDING read-lock); RESERVED = write-lock on the RESERVED byte; PENDING = write-lock PENDING byte; EXCLUSIVE = write-lock on the SHARED range.
* **In-process arbitration:** all connections of one process to one inode share a `unixInodeInfo`; conflicts *between connections of the same process* are decided in user space (`pFile->eFileLock != pInode->eFileLock && (pInode->eFileLock >= PENDING || eFileLock > SHARED)` → `SQLITE_BUSY`) **[src]** @43846-43853 **without any `fcntl`**. Consequence: same-process contention is visible *only* to the VFS shim, never to `/proc/locks`/eBPF.
* Conflict rules used by the replay model (other connections' levels):

| Request | Fails (BUSY) if another connection holds | On failure, requester's level becomes |
|---|---|---|
| SHARED | PENDING or EXCLUSIVE | unchanged (NONE) |
| RESERVED | RESERVED, PENDING or EXCLUSIVE | unchanged (SHARED) |
| EXCLUSIVE | any SHARED (blocking), or RESERVED/PENDING/EXCLUSIVE | **PENDING** if it held RESERVED (VFS keeps the PENDING lock) — *inferred transition, cross-checked against shim shadow level* |

* A PENDING holder blocks **new readers**; it waits for existing SHARED holders to drain → chains `new reader → PENDING writer → SHARED readers (root)`.
* SQLite's busy handler is not invoked when it could deadlock (a connection holding SHARED that fails to get RESERVED returns BUSY immediately; `btreeInvokeBusyHandler`/`TRANS_NONE` logic @77883-77903 **[src]**) → such failures show **no `xSleep` retries**; the analyzer uses this to label `deadlock_avoided`.
* Failed locks are **not always application waits**: checkpoint-on-close tries EXCLUSIVE, hot-journal detection calls `xCheckReservedLock`, WAL read-slot probing retries internally. The analyzer separates *probes* from *waits* (§10.2).

### 5.2 WAL mode (**[src]** @68523-68528, 68702, 46520-46521)
* Lock slots passed to `xShmLock(offset, n, flags)`: `0=WRITE`, `1=CKPT`, `2=RECOVER`, `3+i=READ(i)` for `i∈0..4` (`WAL_NREADER=5`, `SQLITE_SHM_NLOCK=8`). `WAL_ALL_BUT_WRITE=1` (recovery/restart lock slots 1..7 with `n=7`).
* Physical bytes in the `-shm` file: `UNIX_SHM_BASE=(22+8)*4=120`, slot `i` ↔ byte `120+i`; byte `128` is the deadman-switch (not an `xShmLock` slot, so the shim never sees it, but `/proc/locks` does) **[src]**.
* Legal flag combos: `LOCK|SHARED`, `LOCK|EXCLUSIVE`, `UNLOCK|SHARED`, `UNLOCK|EXCLUSIVE`. `WRITE` is only ever exclusive. A reader holds `SHARED` on `READ(k)` for the duration of its read transaction; the **read-mark value** `aReadMark[k]` (in shared memory) pins the WAL frame up to which a checkpoint may backfill.
* A writer takes `EXCLUSIVE` on `WRITE`; checkpointers take `CKPT`; `FULL/RESTART/TRUNCATE` also take `WRITE`, then try `EXCLUSIVE` on `READ(1..4)` to prove no reader is pinning frames — a `BUSY` there **is the starvation signature**; a PASSIVE checkpoint instead tentatively takes the slot and, on failure, limits the backfill to that reader's mark.
* **Stale snapshot:** `sqlite3WalBeginWriteTransaction` *acquires* `WRITE` **successfully**, compares the connection's cached header with the live wal-index header, and on mismatch returns `SQLITE_BUSY_SNAPSHOT` after **releasing** `WRITE` **[src]** @72060-72075. So a stale-snapshot failure shows up in the lock stream as *a successful `WRITE` acquire followed immediately by its release by a connection that holds a `READ(k)` lock* — **not** as a failed lock. Detection therefore needs (a) lock pattern, (b) a header-change witness (another connection's `WRITE` cycle after this connection's `READ` start, or `iChange`/`mxFrame` via wal-peek), (c) preferably the error code from an integration wrapper (`SQLITE_BUSY_SNAPSHOT=517`). The "blocker" in this case is an **invalidator**, not a holder; it is represented by a different edge type (`invalidated_by`).
* WAL with `locking_mode=EXCLUSIVE` uses heap memory for the wal-index; no `xShm*` events occur and only `xLock(EXCLUSIVE)` is visible. Recorded via `pragma` events so the analyzer can say why.
* In WAL mode each connection keeps `SHARED` on the database file for its lifetime; contention lives in the shm slots.

### 5.3 Linux/POSIX facts affecting attribution
* POSIX `fcntl` locks belong to the **process**, not the thread or fd; closing *any* fd for the file drops the process's locks (SQLite defers closes to defend against this). Kernel and `/proc/locks` therefore cannot distinguish threads or connections (`fl_pid` = process id as seen in the reader's PID namespace).
* The SQLite unix VFS never blocks in the kernel (non-blocking `F_SETLK`), so *all waiting time is user-space sleeping in the busy handler* (visible via `xSleep`), which is what makes interval reconstruction from VFS events exact.

## 6. Internal C structures (contract — see `include/lockscope.h`)

```c
/* Event cell: fixed 256 bytes, cache-line aligned; text is truncated, never allocated. */
typedef struct ls_event {
  uint64_t seq;            /* per-process attempt counter; gaps == dropped events      */
  uint64_t t_start_ns;     /* CLOCK_MONOTONIC before the real call (or callback time)  */
  uint64_t t_end_ns;       /* after the real call; == t_start for point events         */
  uint16_t type;           /* LS_EV_*                                                   */
  uint16_t flags;          /* LS_F_SQL_TRUNC, LS_F_PROBE_HINT, LS_F_RECOVERED ...       */
  int32_t  rc;             /* result of the real call (extended code if known)          */
  uint32_t tid;            /* gettid() cached in TLS                                    */
  uint32_t conn_no;        /* 0 = unbound                                               */
  uint32_t file_no;        /* process-unique, never reused                              */
  uint32_t db_no;          /* process-unique db identity index                          */
  uint8_t  lvl_req, lvl_before, lvl_after;       /* rollback levels 0..4                */
  uint8_t  shm_off, shm_n, shm_flags, ctx_level; /* WAL slot call; SQL ctx E/S/M/N      */
  uint32_t stmt_no;        /* statement attribution (0 = none)                          */
  uint16_t active_stmts, txn_state;              /* sampled at the call                 */
  uint64_t a0, a1, a2, a3; /* type-specific: sql_id, duration_ns, shm masks, sleep_us   */
  char     text[112];      /* path / sql text / pragma / tag (NUL-terminated, truncated)*/
} ls_event;

typedef struct ls_cell { _Atomic uint64_t turn; ls_event ev; char pad[256-8-sizeof(ls_event)]; } ls_cell;
```
(`sizeof(ls_event)` is static-asserted `<= 248`; exact layout finalised in `T0-03` and frozen.)

```c
typedef struct ls_db {            /* one per distinct (dev,ino) in this process */
  uint32_t db_no; uint64_t dev, ino; char path[PATH_MAX]; uint32_t nref; } ls_db;

typedef struct ls_conn {          /* one per sqlite3*, created by auto-extension */
  uint32_t conn_no;               /* monotonic, never reused (even if sqlite3* address is) */
  _Atomic uint32_t refs;          /* conn registry ref + each bound file ref */
  sqlite3 *db;                    /* informational ONLY; never dereferenced after close */
  _Atomic uint32_t main_file_no, tid_open, active_stmts, last_txn_state;
  uint64_t open_ns; char tag[64];
  ls_stmt_slot stmts[8];          /* small ring of active statements for ctx_level S/M */
} ls_conn;

typedef struct ls_file {          /* lives INSIDE the sqlite3_file the pager owns */
  sqlite3_file base;              /* MUST be first; base.pMethods = &ls_io_v{1,2,3}        */
  uint32_t magic;                 /* 0x4C534631; lets FILE_POINTER lookup validate the cast */
  uint32_t file_no, db_no; uint8_t role;  /* MAIN_DB/WAL/JOURNAL/SUPER/TEMP/OTHER */
  _Atomic(ls_conn*) conn;         /* bound connection or NULL                               */
  uint8_t lvl;                    /* shadow rollback level (for lvl_before + self-check)    */
  uint16_t shm_shared, shm_excl;  /* shadow shm masks (self-check)                          */
  volatile uint32_t *shm0;        /* region-0 pointer from xShmMap (read-only peek)         */
  /* sqlite3_file real follows at the next 8-byte aligned offset: szOsFile = sizeof(ls_file)+base->szOsFile */
} ls_file;
```
`sqlite3_file *real = (sqlite3_file*)((char*)p + ROUND8(sizeof(ls_file)))`.

### 6.1 Pass-through completeness (answer to "is wrapping three callbacks enough?" — **no**)

Methods that **must** be forwarded; those marked ★ are additionally recorded.

| Layer | Methods |
|---|---|
| `sqlite3_vfs` (v1) | `xOpen`★, `xDelete`★, `xAccess`, `xFullPathname`, `xDlOpen`, `xDlError`, `xDlSym`, `xDlClose`, `xRandomness`, `xSleep`★ (busy-handler sleeps), `xCurrentTime`, `xGetLastError` |
| `sqlite3_vfs` (v2) | `xCurrentTimeInt64` |
| `sqlite3_vfs` (v3) | `xSetSystemCall`, `xGetSystemCall`, `xNextSystemCall` (needed for fault-injection test-ability and correctness of unix VFS testing hooks) |
| `sqlite3_io_methods` (v1) | `xClose`★, `xRead`, `xWrite`, `xTruncate`, `xSync`★, `xFileSize`, `xLock`★, `xUnlock`★, `xCheckReservedLock`★, `xFileControl`★(pragma/BUSYHANDLER observe, everything forwarded; `SQLITE_FCNTL_VFSNAME` result prefixed), `xSectorSize`, `xDeviceCharacteristics` |
| (v2) | `xShmMap`, `xShmLock`★, `xShmBarrier`, `xShmUnmap`★ |
| (v3) | `xFetch`, `xUnfetch` (memory-mapped I/O; the pointer returned is the base VFS's and must be handed back untouched) |

Structural rules: `iVersion` of the wrapper VFS = `min(base->iVersion, 3)`; each file selects the io-methods table whose version equals `min(real->pMethods->iVersion, 3)` (so a v1 base never exposes shm methods); `szOsFile` accounts for the embedded real file; on `xOpen` failure `base.pMethods` stays `NULL` (SQLite then won't call `xClose`); `pOutFlags` forwarded; the wrapper never changes `rc`; unknown `xFileControl` opcodes are forwarded verbatim and return the base's code (`SQLITE_NOTFOUND` preserved); `xDlSym` returns the base pointer; wrapper VFS name `lockscope` (optionally registered as default); the base is resolved **once** by name at registration.

## 7. Connection ↔ file ↔ SQL correlation design

**Problem:** a `sqlite3_file*` is a *file* handle. It is not a connection, a transaction or a statement, and `xLock` does not receive a `sqlite3*`.

**Key facts:** (1) For the **main database file**, `sqlite3_file_control(db, "main", SQLITE_FCNTL_FILE_POINTER, &p)` is answered *inside SQLite* **[src]** @196861 and returns the pager's outermost `sqlite3_file*` — i.e. **our wrapper**. (2) `xShmLock`/`xShmMap` are invoked on the main-db file handle, so WAL lock events inherit its binding for free. (3) The `-wal` and `-journal` files have their own handles (`SQLITE_FCNTL_JOURNAL_POINTER` exists for the journal); they are bound through the same `db_no` and the main file's connection. (4) SQLite offers no hook between `sqlite3*` and the VFS except these file-control calls.

### 7.1 Binding protocol

```mermaid
sequenceDiagram
  participant App
  participant SQ as SQLite open
  participant AE as lockscope auto-extension
  participant V as shim xOpen
  App->>SQ: sqlite3_open_v2(path, vfs=lockscope | default)
  SQ->>V: xOpen(MAIN_DB) → ls_file{file_no=7, db_no}
  SQ->>AE: auto_extension(db)  (end of open)
  AE->>AE: conn = new ls_conn(conn_no=3)
  AE->>SQ: sqlite3_file_control(db,"main",FILE_POINTER,&p)
  AE->>AE: p->pMethods ∈ ls_io_v*? && p->magic OK → bind(file 7 ↔ conn 3) ; emit conn_open + conn_bind
  AE->>SQ: sqlite3_trace_v2(db, STMT|PROFILE|CLOSE, cb, conn)
  AE->>SQ: create_function(lockscope_conn_id / lockscope_tag / lockscope_note)
  Note over SQ,V: all later xLock/xShmLock on file 7 are attributed to conn 3
```

* **Lifetime/aliasing.** `file_no` and `conn_no` are monotonically increasing 32-bit counters per process and are **never reused**; the raw pointers are never used as identity in logs. The shim writes `conn_bind(conn_no,file_no,t)`; the analyzer attributes events by `(proc, file_no)` ↦ `conn_no` over time, so address reuse after `sqlite3_close` cannot cause mis-attribution. `ls_conn` is refcounted: registry ref + one per bound file; freed when the SQL function destructor and `xClose` have both run. Events for a file after its connection was closed (e.g. WAL cleanup in `xClose`) are tagged with the stored `conn_no` and `conn_state=closing`.
* **Binding is exact for main-db/shm events** (the pointer identity is checked via `magic` + `pMethods`).
* **Limitations (explicit):**
  1. *Shared-cache mode* (`SQLITE_OPEN_SHAREDCACHE`): several `sqlite3*` share **one** pager/file; FILE_POINTER returns the same file for each → file marked `shared_by_n`, lock events get `conn_no=0, conn_ambiguous=true` plus candidate list. Deprecated by SQLite; supported only in degraded mode.
  2. *ATTACH*: attached DB files open later through the same VFS with their own handles; binding attempted lazily from `SQLITE_TRACE_STMT` of `ATTACH` text via `sqlite3_file_control(db,"<alias>",FILE_POINTER)`; otherwise events carry `conn_no=0`.
  3. *Connections opened before the extension was loaded* (e.g. the bootstrap connection, or a pool created earlier) use the old VFS → invisible; reported in `proc_start.notes`.
  4. *Serialized mode with several threads on one connection*: lock events carry the *calling* `tid`, which may differ from `tid_open`; the connection identity remains exact.
  5. `sqlite3_trace_v2` has **one callback slot per connection**. If the application (or Python's `Connection.set_trace_callback`) installs its own, ours is replaced and statement context silently degrades to `ctx_level=N`; the integration wrappers expose a chained-callback API and a warning is emitted when the extension detects loss (periodic re-check of `PROFILE` heartbeat).
  6. Static linking with a private SQLite: not hostable (see non-goals).

### 7.2 SQL / statement context (`ctx_level`)

`xLock` happens *inside* `sqlite3_step()`/`prepare`/`close`; SQLite exposes **no** "step-enter" trace hook, only `STMT` (first step), `PROFILE` (statement finished/reset/finalised, with elapsed ns) and `CLOSE`. The shim maintains `active_stmts` and a small slot table from those two. The SQL attached to a lock event is therefore graded:

| `ctx_level` | Meaning | Source | Analyzer treats as |
|---|---|---|---|
| `E` exact | a statement context explicitly pushed by the language wrapper on this thread (`lockscope_set_context`) and validated against the thread/conn | Python/Java wrapper | **Observed** |
| `S` single | exactly one statement active on the bound connection | trace STMT/PROFILE | **Observed** (the only active statement) |
| `M` multiple | ≥2 statements active (interleaved cursors); candidates listed (`stmt_nos`) | trace | **Candidate set** – inferred, lower confidence |
| `N` none | no active statement (prepare/schema load, close, checkpoint-on-close, idle) | trace | no SQL; explicit |

SQL texts are interned: `sql_def` (once per `sql_id` = 64-bit FNV-1a of the exact text per process) with text truncated to `LOCKSCOPE_SQL_MAX` (default 192 B, flagged); bound parameter values are **never** logged (`sqlite3_sql`, not `expanded_sql`). `LOCKSCOPE_REDACT_SQL=1` replaces literals with `?` using a small tokenizer.

Transaction boundaries are derived, not parsed: `sqlite3_txn_state(db,NULL)` (NONE/READ/WRITE) is sampled on every STMT/PROFILE callback and logged on change (`txn` events) — providing the *idle-in-transaction* evidence (`txn_state != NONE` and `active_stmts == 0`).

## 8. Event recorder concurrency design

* **Queue:** bounded multi-producer/single-consumer ring (Vyukov-style per-cell `turn` counter), `N = 2^14` cells × 256 B = 4 MiB default (`LOCKSCOPE_RING_CELLS`, ≤ 2^18). Producers never take a mutex, never call `malloc`, never block, never `write(2)`.
* **Enqueue** (≈ 30–60 ns uncontended): `ticket = atomic_load(enq)`; `cell = ring[ticket & mask]`; `dif = load_acquire(cell.turn) - ticket`; `dif==0` → `CAS(enq, ticket, ticket+1)` then fill, `store_release(cell.turn, ticket+1)`; `dif<0` → **full: drop**; `dif>0` → reload.
* **Sequence numbers:** `seq = atomic_fetch_add(&g.seq, 1)` is taken **before** the enqueue attempt. A dropped event therefore *consumes* a `seq` and leaves a **detectable gap**; the log is not strictly `seq`-ordered (two producers may enqueue out of order) — the analyzer sorts and detects gaps by set difference. Dropped counts are accumulated per class (`LOCK`, `CTX`, `INFO`) and emitted by the flusher as `drop_report{first_seq,last_seq_seen,counts}` records.
* **Back-pressure policy:** when ring occupancy exceeds 75 %, low-value event classes (`INFO`: `file_stats`, `pragma`, `sleep`, `stmt_end`) are dropped first so lock events survive; `LOCK` class is dropped only when the ring is completely full.
* **Consumer:** one flusher thread per process (created lazily at init, `pthread_atfork` child handler re-creates everything). Loop: drain ≤ 4096 cells → format into a 256 KiB buffer → `write(2)` to the `O_APPEND` JSONL file → publish `flushed_upto` in the ring header → idle sleep `LOCKSCOPE_FLUSH_MS` (default 5 ms, `clock_nanosleep`, no producer-side wake-up syscalls). Every 1 s: emit `file_stats` (I/O aggregates) and `recorder_stats`. At most one OS snapshot (`/proc/locks` filtered by db inode) per 100 ms is triggered by the flusher if a failed lock with wait ≥ threshold was drained (never from the lock path).
* **Termination safety (graded):**
  1. Clean exit / `lockscope_shutdown()` / `atexit` + library destructor → stop flag, join flusher, final drain, `proc_end` with counters, `fsync`.
  2. `SIGTERM/SIGINT` etc.: no handler is installed by default (a library must not steal signals); the ring is file-backed, so
  3. **`SIGKILL`/crash**: the ring is a `MAP_SHARED` file (`proc-<id>.ring`, exact 64-byte `ls_ring_hdr` header + `cell_count` 256-byte `ls_cell` slots; see `core/internal.h`). Dirty pages survive process death (kernel page cache). `lockscope recover <run>` replays cells with `turn-1 >= flushed_upto` into `proc-<id>.recovered.jsonl` (flag `recovered:true`), and the analyzer ingests them automatically. Not protected: kernel panic/power loss (documented).
  4. `fork()` child: handler re-inits recorder (new `proc_id`, new files, fresh ring, new flusher). Parent connections are not valid in the child (SQLite forbids it); events from inherited handles are tagged `inherited:true` and ignored for attribution.
* **Memory ordering:** all cross-thread publication via release/acquire; counters relaxed; peeks of the wal-index (`core/walpeek.c`) read the two exact 48-byte `WalIndexHdr` copies plus the 40-byte `WalCkptInfo` (136 bytes / 34 words total) using relaxed 32-bit atomic loads (benign race by design, documented; torn reads are flagged via `LS_F_WAL_TORN` when the two header copies differ).
* **Never in the lock path:** `malloc`, `printf`, `/proc` access, SQLite API calls that take the connection mutex (the callbacks run with it held; only `sqlite3_sql`, `sqlite3_txn_state`, `sqlite3_stmt_*` read-only calls are allowed in the trace callback).

## 9. Process identity and PID reuse

`proc_start` carries `{boot_id (/proc/sys/kernel/random/boot_id), pid, ppid, start_ticks (stat field 22), pidns (readlink /proc/self/ns/pid), exe, cmdline[0..3], mono_ns, real_ns, lockscope_ver, sqlite_ver, host_sqlite_source_id, features, ring_cells}`. `proc_id` = hash of `(boot_id,pid,start_ticks)`. Two logs with the same `pid` but different `start_ticks` are different processes. For `/proc` lookups the sampler re-reads `start_ticks` and discards a snapshot row if it differs (PID reused between snapshot and use). Different `boot_id` ⇒ refuse to merge (clocks incomparable). Different `pidns` ⇒ `/proc/locks` PIDs are translated or flagged `ns_mismatch`.

## 10. Multi-process ordering and merging

### 10.1 Clock
`CLOCK_MONOTONIC` is one system-wide clock for all processes of a boot (vDSO read ≈ 20 ns), unaffected by wall-clock steps, and equal to `bpf_ktime_get_ns()` (so eBPF events merge without conversion). Not comparable across reboots/hosts; time namespaces (containers with `CLONE_NEWTIME`) are detected by comparing `(real-mono)` offsets across `proc_start`s (tolerance 50 ms) → warning.

### 10.2 Interval semantics (why ordering is safe)
Each VFS event records `[t_start,t_end]` bracketing the real call. Effective ownership time is bracketed to **over-approximate holds**:

| Event | Real transition instant lies in | Analyzer uses |
|---|---|---|
| lock OK | `[t_start,t_end]` | hold starts at `t_start` (possible), is certain from `t_end` |
| unlock | `[t_start,t_end]` | hold certain until `t_start`, possible until `t_end` |
| lock BUSY | attempt overlaps `[t_start,t_end]` | conflict evaluated against holds that are *possible or certain* anywhere in this interval |

Causality: if B's lock succeeds after A's unlock in the kernel, then `A.unlock.t_start ≤ real_unlock ≤ B.real_lock ≤ B.lock.t_end` ⇒ A's `t_start` precedes B's `t_end`, so replay never has two exclusive holders simultaneously except inside deliberately marked overlap windows (reported as `ordering_uncertain`).

Merge: k-way heap merge on key `(t_eff, proc_idx, seq)` where `t_eff = t_end` for acquisitions, `t_start` for releases and failed attempts. Replay processes events in `t_eff` order; **holder queries use the full interval relation** (`definitely_before`, `possibly_overlaps`) so a failed attempt is blamed on a holder with *certain* overlap at confidence `exact`, and on a *possible* overlap at `probable/possible`.

### 10.3 Missing/uncertain data
* Gaps (`seq` set differences + `drop_report`) → the time window `[last_seen_before_gap.t_end, first_seen_after_gap.t_start]` is marked **blind** for that process; any blame inside it is capped at `possible` and says so.
* A process with `proc_start` but no `proc_end` and no recoverable ring is `crashed_or_killed`; its still-held locks are released at the last seen event *or*, if OS evidence exists, at process death.
* A process referenced by OS snapshots but without a log is **uninstrumented** (§12).

## 11. Lock-state reconstruction

```python
# analyzer/model.py (internal contract; frozen in T3-00)
ConnKey = tuple[str, int]                       # (proc_id, conn_no)

class RollbackState:                            # per db_id
    level: dict[ConnKey, int]                   # 0..4 (NONE,SHARED,RESERVED,PENDING,EXCLUSIVE)
    since: dict[ConnKey, Interval]              # when current level became certain / possible

class WalState:                                 # per db_id
    excl: list[Optional[ConnKey]]               # len 8 (slot-indexed)
    shared: list[set[ConnKey]]                  # len 8
    since: dict[tuple[int,ConnKey,str], Interval]
    peek: Optional[WalPeek]                     # last (mxFrame, nBackfill, readmarks[5], iChange)

class Wait: id, waiter: ConnKey, db_id, resource: Resource, level_req, first_fail: Interval,
            attempts: list[EvRef], sleeps: list[EvRef], end: Optional[Interval],
            outcome: Literal["resolved","abandoned","timeout_inferred","open_at_end"],
            intent: Literal["wait","probe"], blockers: list[BlockerObs]
class BlockerObs: holder: ConnKey|OsHolder, holder_level, overlap: Interval, certainty, evidence: list[EvRef]
class Edge: waiter, holder, resource, kind: Literal["blocked_by","invalidated_by"], interval, certainty
class Finding: id, classification, severity, confidence{level,score,factors}, subjects, facts[EvRef], inferences[{claim,rule,basis}], sql, wait_ms, explanation, remediation
```

* Transition tables: rollback in §5.1; WAL slot rules: `EXCLUSIVE` success → `excl[s]=c`; `SHARED` success → `shared[s].add(c)`; `UNLOCK|EXCLUSIVE` → `excl[s]=None`; `UNLOCK|SHARED` → `shared[s].discard(c)`; `n>1` calls expand to slots `off..off+n-1`; closes (`xClose`, `xShmUnmap(delete)`) release everything for that file (`implicit_release` events synthesised by the analyzer, flagged).
* **Self-check oracle:** every shim event carries `lvl_before` / shm-mask shadows maintained from *real call results* inside the shim; the analyzer's replayed state must equal the shadow at every event (`model_divergence` counter). Divergence ⇒ a bug in the model or missed events, surfaced loudly in reports and used as a test oracle (TEST_PLAN §6).

## 12. Blocking graph and wait algorithm

1. **Replay** merged events in `t_eff` order maintaining `RollbackState`/`WalState` per `db_id`.
2. **Failed attempt** (`rc` primary code `SQLITE_BUSY`/`LOCKED`): compute `conflicts(request, state)` (tables §5) against *other* connections; each holder inherits certainty from interval overlap (§10.2). If the set is empty ⇒ emit `unexplained_conflict(window, blind?)` (feeds external-holder logic) — **never invent a holder.**
3. **Open/extend wait** keyed by `(waiter, db_id, resource-class)` at the first failure; subsequent failures and `xSleep` events by the same connection extend it; `intent=probe` if the pattern matches a known internal probe (checkpoint-on-close, tentative PASSIVE checkpoint read-slot try, `xCheckReservedLock`) and no retry/error follows.
4. **Close wait:** `resolved` on a later success of the same resource at ≥ requested level; `abandoned` on (priority) integration `app_error` with `SQLITE_BUSY*`, a `stmt_end` of the active statement after a failure with no success in between, or connection close; `timeout_inferred` after `abandon_gap` (default 5× the largest observed `xSleep`, min 2 s) with no further event from that waiter; `open_at_end` at end of trace.
5. **Blockers over time:** while a wait is open, re-evaluate conflicts at every state change in the db; each distinct holder yields an interval `overlap`; a wait can have many holders (SHARED readers blocking EXCLUSIVE; READ(k) readers blocking checkpoint).
6. **Graph snapshot at time t:** nodes = connections (+ `os:<pid>` pseudo-nodes), edge `waiter→holder` for every open wait/holder overlap. **Roots** = holders with in-edges and no *concurrent* out-edge (a holder that is itself waiting is an intermediate node; e.g. PENDING writer). Chains are enumerated by DFS with a visited set; branching holders produce chain trees.
7. **Cycles:** Tarjan SCC on each snapshot (and on the union of concurrent edges). SCC of size > 1 = reported. If the shim shows one of the waiters returned `BUSY` immediately without `xSleep` ⇒ `deadlock_avoided_by_sqlite` (the designed SQLite behaviour), otherwise `potential_livelock`.
8. **Uncertainty is first-class:** each edge/finding records `certainty ∈ {exact, probable, possible, unattributed}` and `limits[]` (e.g. `blind_window`, `holder_uninstrumented`, `multi_stmt_ctx`, `ordering_overlap`, `shared_cache`).
9. **False-blame controls:** shared-vs-shared never conflicts; a holder whose release is *definitely* before the attempt start is excluded; holders in the "possible" band never raise severity above `info` alone; waits shorter than `min_wait_ms` (default 50) are summarised under `transient_contention` not as findings.

## 13. Root-cause classification

Inputs per wait/holder: hold intervals, statement activity (`stmt_start/end`, `active_stmts`), `txn` state, sleeps, drops, OS snapshots, wal-peek, `app_error`s. Thresholds are configuration (`analyzer/config.toml` defaults below), tuned on **dev** scenario seeds and evaluated on **held-out** seeds (BENCHMARK_PLAN §3.2).

| # | Classification | Trigger (facts) | Inference & required corroboration | Confidence logic | Remediation |
|---|---|---|---|---|---|
| 1 | `long_write_transaction` | A wait ≥ `min_wait` blocked by holder with write-class lock (`RESERVED+` or `WAL_WRITE`) for ≥ `long_write_ms` (1000) **and** statement-active fraction of the hold ≥ 0.5 (statements actually executing) | The writer is slow because of the work in its transaction | high: `ctx_level S/E`, no blind window, holder instrumented; medium: M context; low: uncertainty overlap | batch/shorten txn, move non-DB work out, `busy_timeout`, WAL |
| 2 | `idle_transaction` | Holder with write/read-class lock, `active_stmts==0 && txn_state!=NONE` for ≥ `idle_ms` (750) while a wait is open or hold ≥ `idle_report_ms` | Application opened a transaction/cursor and is not using it ("forgotten") | high if `txn` events + no statement activity during idle; "unfinalised cursor" variant when `active_stmts>0` but no `PROFILE` for ≥ idle time and last stmt is a SELECT | commit/rollback promptly; finalize/close cursors; use context managers |
| 3 | `stale_snapshot_upgrade` | WAL: conn holds `READ(k)` shared from `T0`; another conn's `WRITE` exclusive cycle completes in `(T0, now)`; this conn acquires `WRITE` and releases it within `snapshot_release_ms`; ± `app_error`=517 (BUSY_SNAPSHOT). Rollback: conn at SHARED fails RESERVED with no `xSleep` (upgrade conflict) | Snapshot invalidated by the committer (edge `invalidated_by`) | high with `app_error` 517 *or* peek `iChange` change; medium pattern only | `BEGIN IMMEDIATE` for read-then-write txns; retry on `BUSY_SNAPSHOT` |
| 4 | `wal_checkpoint_starvation` | Checkpoint conn holds `CKPT` and fails `EXCLUSIVE READ(k≥1)`/`WRITE` while connection(s) R hold `SHARED READ(k)` for ≥ `ckpt_reader_ms` (2000); peek shows `nBackfill < mxFrame` growing or `aReadMark[k] < mxFrame` | Old reader pins frames; WAL grows | high with peek evidence + reader age; medium without peek | close/commit the old reader; chunk long reads; `wal_autocheckpoint`, `journal_size_limit` |
| 5 | `external_holder` | Failed attempt with **no** instrumented conflicting holder in replay and no blind window **and** an OS snapshot/eBPF record shows a conflicting lock on the matching byte range by a PID not in the instrumented set (or by an instrumented PID whose replayed state disagrees ⇒ sub-label `os_vs_shim_mismatch`) | Uninstrumented process holds the lock; connection/SQL of the holder unknown | high: OS observed ≥ 2 snapshots covering the wait; medium: 1 snapshot; low: no OS evidence ("unexplained conflict: external holder or missed events") | identify process, fix its transaction; `fuser`, `lsof` |
| – | `transient_contention` (info) | short waits resolved by retry | none | n/a | none |
| – | `unknown` | wait with no rule satisfied | | | collect more data |

Output **always** separates: `facts[]` (each cites event ids/OS record ids) vs `inferences[]` (rule id, reasoning, basis). The confidence score = rule base (0.5–0.9) − penalties (`blind_window` −0.25, `uninstrumented` −0.2, `multi_stmt_ctx` −0.15, `ordering_overlap` −0.1, `no_app_error` −0.1…) + bonuses (`wal_peek_corroborates` +0.1, `app_error_matches` +0.15, `os_snapshot_corroborates` +0.1) mapped to `high ≥ 0.75`, `medium ≥ 0.5`, else `low`. Findings never state a cause as "proven"; phrasing templates use *"observed"* for facts and *"most likely"/"consistent with"* for inferences.

## 14. Linux external-process diagnostics (feature H)

* `oslocks.py` parses `/proc/locks` (`id: POSIX ADVISORY WRITE pid maj:min:ino start end`; waiters carry `->`), maps `maj:min:ino` to the database via `stat()` of the db and `-shm` (`st_dev` major/minor), and maps byte ranges: db file `0x40000000` PENDING, `+1` RESERVED, `+2..+511` SHARED; shm file bytes `120..127` ↔ slots 0..7 (`120+slot`), `128` deadman-switch (idle WAL connection, **not** a blocker).
* `/proc/<pid>/fdinfo/<fd>` `lock:` lines are used to find *which fd/path* holds the lock; `/proc/<pid>/{cmdline,comm,stat,status,cwd,fd}` for process metadata. Reads are best-effort (permissions: same UID; `ptrace_scope` does not block read mode; other users need root) and each failure is recorded as `evidence_gap`.
* `lockscope sample --db X --interval 20ms` writes `os_snapshot` records only on change; plus flusher-triggered snapshots on long failing waits.
* **Documented limits:** locks are per *process* (no thread, no connection); same-process connections are arbitrated in user space and never appear; lock ranges may be coalesced/split by the kernel (interval overlap, not equality); closing *any* fd to the file drops the process's locks; PID namespaces (container needs `--pid=host`, PIDs may read as 0); snapshots race with release (short locks missed); `/proc/locks` pid is the owner's tgid; no SQL, no connection identity, no history.

## 15. Python and Java integration design

| | Python (`stdlib sqlite3`) | Java (`org.xerial:sqlite-jdbc`) |
|---|---|---|
| SQLite host | system `libsqlite3.so.0` (3.45.1 here) | bundled in the driver's native lib (3.55.x for sqlite-jdbc 3.55.0.0) |
| Why identical mechanism is *not* assumed | VFS registry is **per SQLite library instance** (global state inside the library): registering in `libsqlite3.so.0` is invisible to the driver's private copy | same reason in reverse |
| Injection | bootstrap `:memory:` connection → `enable_load_extension(True)` → `load_extension(liblockscope.so)`; init registers VFS + auto-extension in that library instance | bootstrap connection with `SQLiteConfig.enableLoadExtension(true)` → `SELECT load_extension('…/liblockscope.so')` **[verify T0-04b]**; fallbacks F1 `jdbc:sqlite:file:…?vfs=lockscope` URI, F2 Java 21 FFM (`--enable-preview`) calling exported `lockscope_install(sqlite3*)` if JNI symbols are accessible, F3 documented as unsupported |
| Make connections use VFS | `lockscope.connect(path)` → URI `file:<quoted path>?vfs=lockscope` (`uri=True`); or `LOCKSCOPE_DEFAULT_VFS=1` makes it the default so unmodified code works; `lockscope run -- python app.py` injects `sitecustomize` + env | `LockScope.open(url)` helper / `LOCKSCOPE_DEFAULT_VFS=1` |
| Connection id | `SELECT lockscope_conn_id()` (function-only query, does not touch the file **[verify]**) | same |
| SQL tracing | C-side `trace_v2` (works for all connections); wrapper adds exact `ctx_level=E` via `ctypes` call on the same thread (`lockscope_set_context`); error events via `sqlite3.Error.sqlite_errorcode` → `lockscope_note_error` | C-side only by default; exact context optional via FFM; error events from `SQLException.getErrorCode()` through `SELECT lockscope_note('{…}')` |
| Caveats | do not call `set_trace_callback` (replaces ours); `fork` start-method handled by atfork; thread/connection model per `check_same_thread` | JVM virtual threads can migrate carriers between native calls → exact context unavailable, tid may differ; `sqlite-jdbc` sets its own busy timeout (3000 ms default) |

C-API consumed from both (exported, `include/lockscope.h`): `lockscope_install(...)`, `lockscope_set_context(const char*sql, uint64_t token)`, `lockscope_clear_context()`, `lockscope_tag_connection(sqlite3*, const char*)`, `lockscope_note_error(sqlite3*, int rc, const char*)`, `lockscope_flush()`, `lockscope_stats(ls_stats*)`, `lockscope_shutdown()`. SQL functions registered per connection: `lockscope_conn_id()`, `lockscope_tag(text)`, `lockscope_note(text)`.

Environment contract (C ← launcher): `LOCKSCOPE_MODE=off|passthrough|record` (default `record`), `LOCKSCOPE_DIR`, `LOCKSCOPE_RUN_ID`, `LOCKSCOPE_RING_CELLS`, `LOCKSCOPE_FLUSH_MS`, `LOCKSCOPE_SQL_MAX`, `LOCKSCOPE_REDACT_SQL`, `LOCKSCOPE_WAL_PEEK`, `LOCKSCOPE_DEFAULT_VFS`, `LOCKSCOPE_BASE_VFS`, `LOCKSCOPE_RING_FILE` (0 = anonymous ring).

## 16. eBPF integration boundary (optional mode M)

Capability comparison (what each source can and cannot say):

| Information | VFS shim | `/proc` sampler | eBPF (bpftrace, root) |
|---|---|---|---|
| Connection identity, SQL | **yes** (instrumented only) | no | no for syscall mode; *partial* with uprobes (below) |
| Thread id of lock attempt | yes | no (process only) | **yes** (even uninstrumented) |
| Same-process connection contention | **yes** | no | no (never reaches kernel) |
| Lock level semantics | direct | derived from byte range | derived from byte range |
| Failed attempts (`EAGAIN/EACCES`) with exact timestamps from **uninstrumented** processes | no | no | **yes** (`sys_exit_fcntl`) |
| Holder identity for a failed attempt | via replay (instrumented) | snapshot, may miss short locks | none directly; correlate with `/proc/locks` |
| Busy-handler sleeps of uninstrumented process | no | no | yes (`clock_nanosleep/nanosleep`) |
| Process death / SIGSTOP of a holder | no | poll | yes (`sched_process_exit`, signals) |
| Validates shim completeness (lock syscalls the shim never reported) | — | partially | **yes** |
| Overhead | ≈ 100–300 ns/lock call | poll cost | per-syscall tracepoint cost; global |
| Privilege | none | none (same UID) | root/`CAP_BPF`+`CAP_PERFMON`; `perf_event_paranoid=4` here |

**Planned incremental information (and only this):**
1. `os_fcntl` events: `pid, tid, comm, dev:ino, cmd, l_type, l_start, l_len, ret, t_start,t_end` for `F_SETLK/F_SETLKW/F_OFD_*` on files whose `dev:ino` matches watched databases/shm (filter in-kernel) → analyzer maps ranges to lock levels exactly like VFS events and builds **thread-level** pseudo-connections `ext:<pid>/<tid>` — upgrading "external holder: process X (snapshot)" to "external thread X/T acquired RESERVED at t, released at t′", including failed attempts.
2. `os_exit`/`os_stop` events for holder death/suspension.
3. **Stretch (decision gate G4):** uprobes on `sqlite3_prepare_v2`/`sqlite3_step`/`sqlite3_finalize` of a dynamically linked `libsqlite3.so` to recover SQL text and `sqlite3*` for uninstrumented processes (thread/time-window correlation with `os_fcntl`). Not possible for statically linked/stripped SQLite (e.g. `sqlite-jdbc`).
4. Explicit **non-claims:** no connection attribution without uprobes; no visibility of same-process arbitration; not a replacement for the shim.

Tooling decision: **bpftrace 0.20.2 (installed) + BTF**, not libbpf/clang (clang absent). Output JSON lines normalised by `ebpf/collect.py`. A 3-hour spike (`T4-EBPF-1`) produces the capability matrix with measured overhead; the go/no-go for the uprobe stretch is recorded in `docs/EBPF_ASSESSMENT.md`. Because `sudo` is password-protected here, eBPF runs need the user to execute `sudo` commands once — flagged as a human dependency.

## 17. CLI and JSON report schema

Entry point `lockscope` (installed by `pip install -e .`; also `python -m lockscope`).

```
lockscope analyze  <run_dir|files…> [--db PATH|ID] [--format text|json] [--out report.json] [--min-wait-ms N] [--no-os] [--strict]
lockscope db       <run_dir>                     # database identities (dev:ino, path, journal mode, processes, connections)
lockscope blockers <run_dir> [--top N]           # who blocked whom, total/maximum wait, certainty
lockscope chains   <run_dir> [--at T] [--dot]    # blocking chains / trees, roots; Graphviz DOT optional
lockscope timeline <run_dir> [--conn X] [--from T --to T] [--locks-only]
lockscope explain  <run_dir> [FINDING_ID]        # classified causes, facts vs inferences, remediation
lockscope missing  <run_dir>                     # drops, gaps, blind windows, crashed procs, model divergence
lockscope export   <run_dir> --format json|csv|chrome-trace
lockscope recover  <run_dir>                     # salvage crashed-process rings
lockscope sample   --db PATH [--interval 20ms]   # OS lock sampler
lockscope run      [--dir D] -- <cmd…>           # launch with LOCKSCOPE_* env (+python sitecustomize)
lockscope evaluate <run_dir> --ground-truth gt.jsonl   # accuracy scoring
lockscope validate <file.jsonl>                  # schema check
```
Exit codes: `0` analysed, no findings ≥ warning; `1` findings present; `2` input/ingest error; `3` trace integrity problems with `--strict` (drops/divergence).

`report.json` (schema `lockscope.report/1`, JSON-Schema file in `schema/`):
```json
{
  "schema": "lockscope.report/1",
  "generated_at": "…", "lockscope_version": "…",
  "inputs": {"run_id": "…", "processes": [{"proc_id":"…","pid":1,"start_ticks":1,"exe":"…","instrumented":true,"ended":"clean|crashed|recovered"}]},
  "databases": [{"db_id":"…","dev_ino":"259:1234","path":"…","journal_mode":"wal|delete|unknown"}],
  "integrity": {"events":0,"dropped":0,"gaps":[], "blind_windows":[], "model_divergence":0, "ordering_overlaps":0},
  "waits": [{"id":"w1","waiter":{"proc_id":"…","conn_no":3,"tid":0,"tag":"…"},"db_id":"…","resource":"RESERVED|WAL_WRITE|WAL_CKPT|WAL_READ[k]|…","first_fail_ns":0,"end_ns":0,"duration_ms":0,"outcome":"resolved","intent":"wait","blockers":[{"holder":{…},"level":"…","overlap_ms":0,"certainty":"exact","evidence":["p1:1042"]}]}],
  "edges": [{"waiter":"…","holder":"…","kind":"blocked_by|invalidated_by","resource":"…","start_ns":0,"end_ns":0,"certainty":"…"}],
  "chains": [{"at_ns":0,"root":"…","path":[…],"certainty":"…"}],
  "cycles": [{"nodes":[…],"at_ns":0,"verdict":"deadlock_avoided_by_sqlite|potential_livelock"}],
  "findings": [{"id":"f1","classification":"idle_transaction","severity":"warning","confidence":{"level":"high","score":0.86,"factors":[…]},
     "subjects":{"blocker":{…},"victims":[…]},"sql":{"text":"…","ctx_level":"S","stmt_no":12},"wait_ms":0,
     "facts":[{"text":"…","events":["p1:1042","p1:1050"]}],
     "inferences":[{"claim":"…","rule":"R2","basis":["f:1","f:2"]}],
     "explanation":"…","remediation":["…"]}],
  "os_evidence": [{"t_ns":0,"source":"proc_locks","pid":0,"range":[0,0],"decoded":"RESERVED","instrumented":false}],
  "summary": {"waits":0,"max_wait_ms":0,"root_blockers":[…]}
}
```
Everything in the report can be reproduced from the trace directory: `lockscope analyze` is a pure function of its inputs plus the (versioned) config.
