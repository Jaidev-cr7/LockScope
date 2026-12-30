# LockScope

**Connection-level lock-contention attribution and root-cause analysis for SQLite on Linux.**

When SQLite returns `SQLITE_BUSY` (`database is locked`) or `SQLITE_BUSY_SNAPSHOT`, it tells you *that* an operation could not acquire a lock—never *which* application connection held the conflicting lock, for how long, what SQL it was running, or why. OS tools like `lsof`, `/proc/locks`, and `lockwho` can name a lock-holding *process* during a poll, but Linux POSIX byte-range locks are per-process, short locks vanish between poll ticks, and same-process SQLite connections are arbitrated in user space without ever calling `fcntl(2)`.

**LockScope** bridges that gap. It instruments SQLite's Virtual File System (VFS) layer in C, records lock and WAL shared-memory events through a bounded lock-free ring buffer, correlates file handles with connections and SQL statements, replays SQLite's rollback and WAL lock-state machines across processes, reconstructs waiter-to-holder blocking graphs, and produces evidence-backed root-cause explanations that explicitly separate **observed facts** from **inferred causes**.

---

## Architecture

```mermaid
flowchart LR
  subgraph APP["Instrumented Process (C / Python / Java)"]
    T["App Threads"] --> SQ["Host SQLite Engine<br/>(3.45.1 / 3.55.0)"]
    SQ -->|"xLock / xUnlock / xShmLock / xSleep"| SHIM["liblockscope.so<br/>VFS Shim + trace_v2"]
    SHIM -->|"forward unchanged"| BASE["Base VFS (unix)"]
    SHIM -->|"lock-free enqueue (p99.9 359ns)"| RING[("Bounded MPSC Ring<br/>mmap proc-*.ring")]
    RING --> FLUSH["Flusher Thread<br/>(0600 JSONL)"]
  end
  EXT["Uninstrumented Process"] -. "fcntl(2)" .-> K["Linux Kernel<br/>POSIX Lock Table"]
  BASE -. "fcntl(2)" .-> K
  K --> OS["/proc/locks + fdinfo<br/>(or optional bpftrace)"]
  FLUSH --> LOG[/"proc-*.jsonl"/]
  OS --> OSLOG[/"os-sampler.jsonl / ebpf.jsonl"/]
  LOG & OSLOG --> AN["LockScope Analyzer (Pure Python Stdlib)<br/>ingest → k-way merge → state replay → waits → graph → classify"]
  AN --> OUT["CLI Reports & lockscope.report/1 JSON"]
```

- **Hard boundary = JSONL files (`lockscope.event/1`).** The C shim never links to Python, never runs analysis logic on SQLite's locking path, and never spawns servers, brokers, or web dashboards.
- **Portable loadable extension.** `build/liblockscope.so` uses `sqlite3ext.h` (zero undefined SQLite symbols) and returns `SQLITE_OK_LOAD_PERMANENTLY`, so the same `.so` loads into system `libsqlite3.so.0` (Python 3.12 / SQLite 3.45.1), `sqlite-jdbc`'s bundled SQLite (3.55.0), and static C builds.
- **Crash-recoverable ring.** `proc-*.ring` is a `MAP_SHARED` file-backed ring; if a process is killed with `SIGKILL`, `lockscope recover` salvages unflushed events into `proc-*.recovered.jsonl`.

---

## Comparison with Existing Tools

Verified against source code ([docs/PRIOR_ART.md](docs/PRIOR_ART.md)) and measured directly on identical workloads ([docs/BENCHMARKS.md](docs/BENCHMARKS.md)):

| Capability | LockScope | `lockwho` (0.1.0) | `sqlite-wal-doctor` (0.1.0) | SQLite `vfstrace.c` | `lsof` / `/proc/locks` |
|---|---|---|---|---|---|
| Instrumentation required | Loadable VFS `.so` | None (OS poll) | None (DB/conn audit) | Compile-in VFS | None (OS poll) |
| Granularity | **Connection + thread + SQL** | Process (PID) | Database / pragma config | VFS file handle | Process (PID) |
| Same-process 2-conn contention | **Yes (exact conn)** | No (1 PID, 0 waiters) | No | Raw text log only | No |
| 1 ms / 10 ms lock detection | **100% / 100%** | 10% / 10% (`0.1s` poll) | N/A | 100% (unstructured) | 0% / 0% (`0.1s` poll) |
| Failed lock attempts & wait intervals | **Yes (replayed)** | No | No | Raw return codes | No |
| Blocking chains, cycles & root cause | **Yes (facts vs inferences)** | No | Config recommendations | No | No |
| External uninstrumented holders | Yes (`/proc/locks` or eBPF) | **Yes (native strength)** | No | No | Process list only |

*Fairness note:* `lockwho` requires zero instrumentation and works immediately on unmodified processes; LockScope requires loading the VFS extension to achieve connection-, SQL-, and event-level attribution.

---

## Key Measured Results

All numbers below come directly from checked-in benchmark and evaluation artifacts on Intel Core i7-12700H (Linux `7.0.0-44-generic`, Ubuntu 24.04, P-core pinning `taskset -c 0-11`). See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for raw tables, confidence intervals, and reproduction commands.

| Metric | Measured Result | Notes / Trade-offs |
|---|---|---|
| **Held-out blocker attribution** (final post-fix `seeds 10–19`, 230 runs) | **140/140 (100.0%)** exact (`0` partial-only, `0` missed) | Earlier pre-fix runs: `68/70` (`10–14`) & `70/70` (`15–19`) = `138/140` before the `s09_wal` PID-ranking fix (`bench/results/accuracy_heldout*.json`) |
| **Held-out cause classification** (final `seeds 10–19`, 230 runs) | **140/140 (100.0%)** | Scoped to supported labelled scenarios—not a claim of universal real-world accuracy. Calibration: `high` `90/90` (100%), `medium` `44/45` (97.8%), `low` `6/18` (33.3%) |
| **Healthy negative alarms & false blames** (final `seeds 10–19`) | **0/90** on `N1`–`N9`; **0/10** on `S08 WAL`; **9/10** on `S10 WAL` | `9/110` healthy alarms & `13/153` false blames overall—all 13 from `S10 WAL` startup `WAL:RECOVER` probe contention & sub-ms `BEGIN IMMEDIATE` refresh (kept visible, not suppressed) |
| **Differential VFS pass-through** | **3,000 runs, 0 divergences** | 200 seeds × 5 journal modes × 3 modes (`baseline`/`passthrough`/`record`); ASan/UBSan/TSan clean |
| **Crash recovery (`SIGKILL` soak, historical recorded run)** | **12,144 events salvaged**, **8/8** checks PASS | Historical 30.66 s run (`2026-12-30T05:48:39Z`, `soak_recovery_summary.json`): 3/3 `SIGKILL` rings, `64,111` merged events, 0 drops, flat `21.48 MB` RSS & `8` FDs; exact counts vary with timing on re-run |
| **Lock-free ring enqueue** (`tests/c/t_stress.c`) | **p99.9 = 359 ns** (`p50 = 62 ns`, `p99 = 130 ns`) | Post-audit verified (`2026-12-30`); historical pre-audit `t_stress` (`2026-12-29`): `p99.9 = 526 ns` |
| **Micro-write overhead (full record `B3`, 300-cell baseline)** | **+28.6% to +43.9%** | Missed `< 10%` target on synthetic micro-writes (`W2`–`W5`); met on `W1` (`-6.5%`), `W6` (`+3.8%`), `B1` (`-13.1%` to `+9.1%`) |
| **Micro-write event drops (`B3`, 300-cell baseline)** | **24.2%–58.9%** on `W2`–`W5` | Post-audit targeted run (`bench/run_microwrite_targeted.py`, 3 reps × 2 s): **0.00% drops** on `W2`/`W5` `B3`/`B5` (up to `3.98M` events at `330.8k ev/s` on `W5 B3`, `+32.8%` overhead) |
| **Analyzer throughput** (`bench/results/analyzer_scaling.json`) | **47.7k ev/s @ 10k; 38.9k ev/s @ 500k; 36.9k ev/s @ 1M** | Linear `O(N)` post-audit (`500k` `classify`: `234.8s → 3.44s`, **68.2×** speedup; `1M` in `27.1s`, peak RSS `2.04 GB`) |

> **Maturity note:** LockScope is an audited research/engineering diagnostic tool, not a production-hardened commercial APM. Full-recording mode adds measurable overhead on extreme micro-write workloads (mitigated by `LOCKSCOPE_LOCK_ONLY=1`), and uninstrumented processes remain bounded by Linux `/proc/locks` or privileged eBPF visibility.

---

## Installation & Quickstart

Requirements: Ubuntu/Linux (kernel with `/proc/locks`), `gcc`, `make`, Python ≥ 3.10. No system `sqlite3.h` or `sudo` is needed (SQLite 3.55.0 amalgamation is vendored in `third_party/`).

```bash
# 1. Build liblockscope.so and static library
make all

# 2. Install the pure-stdlib `lockscope` CLI (offline-safe)
pip install --no-build-isolation --no-deps -e .

# 3. Run the end-to-end demo (shipped WAL trace + live Python + live Java)
make demo

# 4. Analyze a shipped sample trace
lockscope analyze examples/traces/wal_ckpt_starvation/traces
lockscope explain examples/traces/wal_ckpt_starvation/traces
```

Clean Ubuntu 24.04 container build & verification:
```bash
make docker-test
docker run --rm lockscope:test bash examples/demos/run_demo.sh
```

Full setup details (including Java driver fetch and optional eBPF): [docs/INSTALL.md](docs/INSTALL.md).

---

## Python & Java Integration

### Python (`stdlib sqlite3`, verified on system `libsqlite3.so.0` 3.45.1)

```python
import lockscope_py

lockscope_py.install(trace_dir="./lockscope-traces", run_id="my-run")
with lockscope_py.connect("/tmp/app.db", tag="checkout-worker") as conn:
    conn.execute("BEGIN IMMEDIATE")
    conn.execute("INSERT INTO orders(id) VALUES (?)", (42,))
    conn.commit()
```

Or instrument an unmodified Python app with zero code changes via `sitecustomize`:
```bash
PYTHONPATH=analyzer:integrations/python python3 -m lockscope_py.launcher \
  --dir ./lockscope-traces --run-id zero-code -- your_app.py
```

### Java (`org.xerial:sqlite-jdbc` 3.55.0.0, OpenJDK 21)

`sqlite-jdbc` bundles its own private SQLite engine, so `LockScope.install()` loads `liblockscope.so` directly into that engine via `SELECT load_extension(?)` (`SQLITE_OK_LOAD_PERMANENTLY`):

```java
LockScope.install(Path.of("build/liblockscope.so"), false);
try (LockScope.LockScopeConnection conn =
        LockScope.open(Path.of("/tmp/app.db"), "java-writer-A", 3000)) {
    conn.execute("BEGIN IMMEDIATE");
    conn.executeUpdate("INSERT INTO items VALUES (1)");
    conn.connection().commit();
}
```

Run the included two-thread and two-JVM Java demos:
```bash
bash integrations/java/fetch-driver.sh
make test-java
```

---

## CLI Reference

All 13 subcommands work via `lockscope <cmd>` (or `PYTHONPATH=analyzer python3 -m lockscope <cmd>`):

| Command | Purpose |
|---|---|
| `analyze <dir\|files>` | Full replay, blocking graph, root-cause findings (`--format text\|json`, `--out`, `--strict`) |
| `db <dir>` | Database identities (`dev:ino`, journal mode, processes, connections) |
| `blockers <dir>` | Top blocking connections with total/max wait and certainty |
| `chains <dir>` | Multi-hop blocking chains & roots (`--dot` for Graphviz) |
| `timeline <dir>` | Chronological lock/statement timeline (`--conn`, `--locks-only`) |
| `explain <dir> [ID]` | Detailed facts vs. inferences, confidence factors, and remediation |
| `missing <dir>` | Dropped events, sequence gaps, blind windows, crashed procs, `model_divergence` |
| `export <dir>` | Export `--format json\|csv\|chrome-trace` |
| `recover <dir>` | Salvage unflushed events from crashed `proc-*.ring` files |
| `sample --db <path>` | Poll `/proc/locks` + `fdinfo` into `os-sampler.jsonl` for external holders |
| `run -- <cmd>` | Launch command with `LOCKSCOPE_*` environment configured |
| `evaluate <dir> --ground-truth <gt>` | Score attribution & classification accuracy against ground truth |
| `validate <file.jsonl>` | Validate JSONL against `lockscope.event/1` schema |

Exit codes: `0` clean (no warnings) · `1` warning/critical findings present · `2` input/ingest error · `3` trace integrity error under `--strict`.

---

## Testing & Verification Commands

```bash
make test              # Contract + 8 C suites (incl. t_stress) + Python unit + R01-R05 regressions
make test-passthrough  # Differential VFS equivalence across DELETE/WAL/TRUNCATE/PERSIST/MEMORY
make test-ordering     # Cross-process causality (0 violations) + Python 3.45.1 check
make test-py-int       # Python integration (ctx_level=E, BUSY_SNAPSHOT 517, spawn/fork, sitecustomize)
make test-java         # Java sqlite-jdbc (TwoThreadDemo, TwoJvmDemo, URI & default-VFS modes)
make test-e2e          # Ground-truth harness + scenarios S01-S10 & negatives N1-N9
make eval              # Held-out multi-seed accuracy evaluation
make bench-smoke       # Lightweight 10-cell benchmark smoke check
make bench             # Controlled 300-cell ABBA benchmark (quiet machine, loadavg <= 1.0)
```

---

## Limitations & Trade-offs

- **Linux only; local filesystems only** (NFS/SMB advisory locks unsupported).
- **Uninstrumented external processes** are visible at process granularity via `/proc/locks` (or thread+syscall granularity via optional privileged `bpftrace` on `tracepoint:filelock:fcntl_setlk`), without SQL text or same-process connection splitting.
- **High-rate micro-write overhead:** Full SQL+lock JSONL tracing saturates single-threaded I/O at extreme ops/s; use `LOCKSCOPE_LOCK_ONLY=1` for low-overhead contention capture.
- **SQLite edge cases:** Shared-cache mode (`SQLITE_OPEN_SHAREDCACHE`) flags connection ambiguity; `sqlite3_trace_v2` has one callback slot per connection; WAL `locking_mode=EXCLUSIVE` bypasses `-shm` locks.

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — System design, C structs, ring concurrency, state machines, and classification rules
- [EVENT_SCHEMA.md](EVENT_SCHEMA.md) — Frozen `lockscope.event/1` JSONL & `lockscope.gt/1` contracts
- [docs/INSTALL.md](docs/INSTALL.md) — Build, Python/Java setup, Docker, and environment variables
- [docs/DEMO.md](docs/DEMO.md) — Copy-paste walkthroughs (CLI, Python, Java, WAL starvation, `SIGKILL` recovery)
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) — Measured accuracy, overhead, `lockwho` comparison, and scaling data
- [docs/PRIOR_ART.md](docs/PRIOR_ART.md) — Source-verified comparison with `lockwho`, `sqlite-wal-doctor`, and `vfstrace.c`
- [integrations/java/README.md](integrations/java/README.md) — JVM & `sqlite-jdbc` integration notes
