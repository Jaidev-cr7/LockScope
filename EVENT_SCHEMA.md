# LockScope — Event Schema (`lockscope.event/1`)

This document is the **frozen contract** between the C recorder, the integrations, the OS sampler, the eBPF collector, the harness and the analyzer. Task `T0-03` converts it into `schema/lockscope-event.schema.json` plus golden fixtures; **no parallel agent may start before that task is merged**, and any change after that bumps `v` and requires a fixture update.

## 1. File format

* One JSON object per line (JSONL, UTF-8, `\n` terminated, no pretty printing). Lines > 4 KiB are invalid (SQL/text is truncated at source).
* Common envelope on **every** record:

| Field | Type | Meaning |
|---|---|---|
| `v` | int | schema version (1) |
| `t` | string | record type (§3) |
| `seq` | uint64 | per-process attempt counter; **gaps = dropped events**; not strictly increasing in file order |
| `ts` | uint64 ns | `CLOCK_MONOTONIC` — the *start* of the observed call, or the callback time for point events |
| `te` | uint64 ns | end of the observed call (`te >= ts`; equals `ts` for point events) |
| `p` | string | `proc_id` (12 hex) — present on all records written by the shim; sampler/eBPF records use `src` instead |
| `tid` | int | OS thread id (`gettid`), where meaningful |

Identifiers:

| Id | Definition | Scope / uniqueness |
|---|---|---|
| `proc_id` | `sha1(boot_id|pid|start_ticks)[:12]` | global; unique across PID reuse |
| `conn_no` | process-local monotonically increasing integer starting at 1; `0` = unbound/ambiguous | unique within `proc_id`, never reused, even if the `sqlite3*` address is |
| `file_no` | process-local, increments for every `xOpen` | unique within `proc_id` |
| `db_no` | process-local index into the db table, keyed by `(st_dev, st_ino)` at open | within `proc_id` |
| `db_id` | `"<major>:<minor>:<ino>"` of the main database file (matches `/proc/locks`) — **the cross-process database identity** | global (per host) |
| `stmt_no` | process-local, increments per traced statement execution | within `proc_id` |
| `sql_id` | 64-bit FNV-1a of the exact SQL text, hex | global (same text → same id) |
| Event reference (`eref`) | `"<proc_id>:<seq>"` | global; used in findings as evidence pointers |
| Conn key | `"<proc_id>#<conn_no>"` | global |

Fields marked *opt* may be absent. Unknown fields must be ignored by readers (forward compatibility); unknown `t` values are counted and skipped.

## 2. Enumerations

* **Rollback levels** (`lvl_*`, strings in JSON): `NONE`, `SHARED`, `RESERVED`, `PENDING`, `EXCLUSIVE` (numeric 0–4 internally). Requests only use `SHARED`/`RESERVED`/`EXCLUSIVE`; `PENDING` appears only in inferred/shadow fields.
* **Result `rc`**: SQLite primary result code as int (`0` OK, `5` BUSY, `6` LOCKED, `10` IOERR…); `rcx` carries the extended code when ≠ `rc` (`517` = `SQLITE_BUSY_SNAPSHOT`). `ok` boolean is provided for convenience.
* **Shm flags** (`fl`): array of `"LOCK"|"UNLOCK"` and `"SHARED"|"EXCLUSIVE"` (e.g. `["LOCK","EXCLUSIVE"]`).
* **WAL slots** (`slot`/`slots`): `0 WRITE`, `1 CKPT`, `2 RECOVER`, `3..7 READ0..READ4`; the record stores `off` and `n` exactly as SQLite passed them (n may be >1) and the analyzer expands.
* **`role`** (file): `main_db`, `wal`, `journal`, `super_journal`, `temp`, `other`.
* **`ctx`** (SQL context level): `E`, `S`, `M`, `N` (see ARCHITECTURE §7.2).
* **`txn`**: `NONE`, `READ`, `WRITE` (from `sqlite3_txn_state`), `unk`.

## 3. Record types

### 3.1 Lifecycle
| `t` | Fields (besides envelope) | Notes |
|---|---|---|
| `proc_start` | `boot_id, pid, ppid, start_ticks, pidns, exe, argv0, mono_ns, real_ns, ver (lockscope), sqlite_ver, sqlite_src_id, base_vfs, features[]` (`trace_v2,txn_state,wal_peek,ring_file,…`), `ring_cells, flush_ms, mode, notes[]` | first line of every file; `ts=te=mono_ns` |
| `proc_end` | `reason` (`exit|shutdown|fork_child`), `events_emitted, events_dropped, dropped_by_class{LOCK,CTX,INFO}, flushes, max_ring_fill` | last line on clean exit; absence ⇒ crashed/killed |
| `drop_report` | `first_seq, last_seq, counts{LOCK,CTX,INFO}, since_ns` | flusher-emitted whenever new drops observed; authoritative loss counter |
| `recorder_stats` | `ring_fill, enq, deq, dropped, flush_us_p50, flush_us_max` | 1 Hz |
| `fork` | `child_pid` | parent side; child starts a new `proc_start` with `inherited_from=<parent proc_id>` |

### 3.2 Connection / database / file
| `t` | Fields | Notes |
|---|---|---|
| `db_open` | `db_no, db_id, path, dev, ino, journal_mode_hint?` | first time a main-db file is opened in this process |
| `file_open` | `file_no, db_no, role, path, flags (SQLITE_OPEN_* int), rc` | for `main_db/wal/journal/...`; `ts..te` = xOpen duration |
| `file_close` | `file_no, db_no, role, rc, implicit_release:{lvl, shm_shared, shm_excl}` | `implicit_release` = what the shadow state says was still held at close (analyzer synthesises the releases) |
| `conn_open` | `conn_no, tid_open, sqlite_handle (hex, informational only)` | from auto-extension |
| `conn_bind` | `conn_no, file_no, db_no, via` (`file_pointer|attach|tls_fallback`), `shared_cache?` | the correlation event; every subsequent `file_no` event belongs to `conn_no` until `conn_close` |
| `conn_tag` | `conn_no, tag` | `lockscope_tag()` / wrapper label |
| `conn_close` | `conn_no, open_ns, stmts_total` | from `SQLITE_TRACE_CLOSE` |

### 3.3 Locking (the core events)
| `t` | Fields | Notes |
|---|---|---|
| `lock` | `file_no, db_no, conn_no, lvl_req, lvl_before, rc, rcx?, ok, ctx, stmt_no?, stmts[]?, active, txn, sql_id?` | **xLock**. `lvl_before` is the shim's shadow of what this *file handle* held before. `ts..te` = real call duration. If `ctx=M`, `stmts` lists candidate `stmt_no`s |
| `unlock` | `file_no, db_no, conn_no, lvl_to, lvl_before, rc, ctx, stmt_no?, active, txn` | **xUnlock** (`lvl_to` is `SHARED` or `NONE`); `ts` = start of call = effective release bracket start |
| `chkres` | `file_no, db_no, conn_no, held (bool, pResOut), rc` | **xCheckReservedLock** — evidence of "someone holds RESERVED+" (hot-journal checks) |
| `shm_lock` | `file_no, db_no, conn_no, off, n, fl[], rc, rcx?, ok, ctx, stmt_no?, active, txn, shadow_shared, shadow_excl (bitmasks of this handle before the call)` | **xShmLock** |
| `shm_map` | `file_no, region, sz, extend (0/1), rc` | low volume; first map triggers `wal_peek` capability |
| `shm_unmap` | `file_no, delete (0/1), rc` | releases region |
| `wal_peek` | `file_no, conn_no, mx_frame, n_backfill, n_backfill_attempted, read_marks[5], i_change, pgsz?, torn (bool)` | read-only sample of the wal-index through the xShmMap pointer, taken on selected shm events and at 1 Hz while a checkpoint wait is open; **torn=true** if the two header copies disagree |
| `sleep` | `conn_no?, file_no?, us` | **xSleep** — the busy handler's sleep (`conn_no` from TLS if any) |
| `sync` | `file_no, role, flags, rc` | **xSync**; `ts..te` duration (slow commit I/O evidence) |
| `delete` | `path, role?, sync_dir, rc` | **xDelete** (e.g. journal deletion = rollback-mode commit end) |
| `pragma` | `file_no, conn_no, name, arg, rc` | observed through `SQLITE_FCNTL_PRAGMA` (`journal_mode`, `locking_mode`, `synchronous`, …) |
| `fcntl_busyhandler` | `file_no, conn_no` | `SQLITE_FCNTL_BUSYHANDLER` seen (optional) |
| `file_stats` | `file_no, reads, writes, bytes_r, bytes_w, read_ns, write_ns, syncs, sync_ns, interval_ms` | 1 Hz aggregate; replaces per-I/O events |

### 3.4 SQL / transaction context
| `t` | Fields | Notes |
|---|---|---|
| `sql_def` | `sql_id, len, truncated (bool), text` | once per process per text |
| `stmt_start` | `conn_no, stmt_no, sql_id, autocommit (bool), txn, active_after` | `SQLITE_TRACE_STMT` |
| `stmt_end` | `conn_no, stmt_no, dur_ns, txn, active_after` | `SQLITE_TRACE_PROFILE` (statement halted: done/reset/finalize); **missing `stmt_end` for a long time = unfinished cursor** |
| `txn` | `conn_no, from, to` | emitted on `sqlite3_txn_state` change observed at a trace callback; also after PROFILE, so idle-in-txn is detectable |
| `app_error` | `conn_no?, rc, rcx?, msg (≤96), op?` | from language wrappers (`lockscope_note_error`); makes `BUSY`/`BUSY_SNAPSHOT` outcomes observed rather than inferred |
| `app_note` | `conn_no?, text` | free-form (harness labels, never used for attribution) |

### 3.5 OS and eBPF sources (envelope uses `src` instead of `p`)
| `t` | Fields | Notes |
|---|---|---|
| `os_snapshot` | `src` (`sampler|flusher|ebpf_proc`), `db_id, boot_id, locks:[{kind (POSIX/FLOCK/OFDLCK), mode (READ/WRITE), pid, pid_ns_ok, start_ticks?, file ("db"/"shm"/"other"), start, end, decoded (e.g. "RESERVED","SHARED","WAL_WRITE","WAL_READ2","SHM_DMS"), waiting (bool), fd?, comm?, cmdline?}], gaps[] (permission errors)` | `ts=te` = time of the `/proc/locks` read (point sample; a lock may have come and gone between samples) |
| `os_fcntl` | `src:"ebpf", pid, tid, comm, db_id, file ("db"/"shm"), cmd, l_type, start, len, ret` | one per `fcntl` lock syscall, `ts..te` syscall bracket |
| `os_exit` | `src:"ebpf", pid, tid, code` | holder process exit |
| `os_stop` | `src:"ebpf", pid, sig` | SIGSTOP/SIGTSTP/SIGCONT |
| `os_sql` | `src:"ebpf", pid, tid, handle, stmt, text` | stretch uprobe path |

### 3.6 Harness ground truth (separate file `ground_truth.jsonl`, schema `lockscope.gt/1`)
Written **by the scenario code itself**, independent of the shim (own `CLOCK_MONOTONIC` timestamps, own role names). Not part of the event stream and never consumed by `analyze`.

| `t` | Fields |
|---|---|
| `gt_run` | `scenario, variant, seed, db_path, journal_mode, expected: {…}` |
| `gt_worker` | `worker, pid, tid?, role` (`holder|victim|reader|checkpointer|external|bystander`), `conn_label` |
| `gt_step` | `worker, op` (`begin_write|hold_start|hold_end|commit|attempt_write|attempt_ok|attempt_busy|...`), `ts, te?, sql?` |
| `gt_expect_wait` | `victim, blockers[], blocker_kind (conn|external_proc|invalidator), cause (classification label), min_wait_ms, severity_expected` |
| `gt_expect_none` | `reason` (healthy workload: no finding ≥ warning expected) |

The mapping `conn_label ↔ (proc_id, conn_no)` is established by the connection `tag` (`lockscope_tag("worker-A")`), logged by the shim as `conn_tag`; the *evaluator* joins on tag — the analyzer itself never uses tags for attribution logic (so the harness cannot leak ground truth into the analysis).

## 4. Examples

```json
{"v":1,"t":"proc_start","p":"a1b2c3d4e5f6","seq":0,"ts":812345678901,"te":812345678901,"tid":4242,"boot_id":"…","pid":4242,"ppid":1,"start_ticks":9988776,"pidns":"pid:[4026531836]","exe":"/usr/bin/python3.12","argv0":"app.py","mono_ns":812345678901,"real_ns":1798550000000000000,"ver":"0.1.0","sqlite_ver":"3.45.1","base_vfs":"unix","features":["trace_v2","txn_state","wal_peek","ring_file"],"ring_cells":16384,"flush_ms":5,"mode":"record"}
{"v":1,"t":"conn_bind","p":"a1b2c3d4e5f6","seq":3,"ts":812345700000,"te":812345700000,"tid":4242,"conn_no":1,"file_no":1,"db_no":1,"via":"file_pointer"}
{"v":1,"t":"lock","p":"a1b2c3d4e5f6","seq":41,"ts":812346000100,"te":812346000900,"tid":4242,"file_no":1,"db_no":1,"conn_no":1,"lvl_req":"RESERVED","lvl_before":"SHARED","rc":5,"ok":false,"ctx":"S","stmt_no":7,"active":1,"txn":"READ","sql_id":"9f3a…"}
{"v":1,"t":"shm_lock","p":"a1b2c3d4e5f6","seq":57,"ts":812346100000,"te":812346100350,"tid":4243,"file_no":1,"db_no":1,"conn_no":2,"off":4,"n":1,"fl":["LOCK","EXCLUSIVE"],"rc":5,"ok":false,"ctx":"N","active":0,"txn":"READ","shadow_shared":0,"shadow_excl":0}
{"v":1,"t":"drop_report","p":"a1b2c3d4e5f6","seq":900,"ts":812347000000,"te":812347000000,"first_seq":601,"last_seq":613,"counts":{"LOCK":2,"CTX":0,"INFO":11}}
```

## 5. Validation rules (enforced by `lockscope validate` and ingest)

1. Every file starts with exactly one `proc_start`; `proc_id` identical on all lines.
2. `te >= ts`; `ts` of a given process's events are monotone *per thread* (not globally).
3. `seq` unique per process; gaps are reported, duplicates are an error.
4. `file_no`/`conn_no` referenced by an event must have a prior `file_open`/`conn_open` in the same process — otherwise the event is kept but flagged `orphan_ref` (this happens legitimately when `drop_report` covers the opener).
5. `lock.lvl_before` / `shm_lock.shadow_*` must equal the replayed state when no gaps intervene (`model_divergence`).
6. `shm_lock` flag combination ∈ the four legal combinations of SQLite; `off+n ≤ 8`.
7. Merge precondition: all merged processes share `boot_id`.

## 6. Size and rate budget (drives ring and flusher sizing)

Typical JSONL line 200–350 B. A rollback write transaction emits ≈ 10–14 lock-class records (SHARED, RESERVED, EXCLUSIVE, unlock×2, journal open/sync/delete, stmt_start/end); a WAL commit ≈ 6–10 (WRITE lock/unlock, READ lock/unlock ×2, stmt). At 50 k txn/s ≈ 0.5 M events/s ≈ 150 MB/s of JSON: beyond sustained flusher capability on this laptop; the ring (4 MiB = 16 k events ≈ 30 ms at that rate) then drops `INFO` first. BENCHMARK_PLAN §3.7 measures the real loss curve rather than assuming it; sampling modes (`LOCKSCOPE_LOCK_ONLY=1`: only lock/shm/sleep events, ~3× fewer bytes) are the documented release valve.
