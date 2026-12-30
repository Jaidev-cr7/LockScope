# LockScope — Reproducible Demos & Walkthroughs

All commands below assume you are at the repository root after building `build/liblockscope.so` (`make all`). If you installed the CLI (`pip install --no-build-isolation --no-deps -e .`), you can run `lockscope ...` directly; otherwise prefix with `PYTHONPATH=analyzer python3 -m lockscope ...`.

---

## 1. Quick End-to-End Demo & Shipped Sample Traces

### Run the Built-In Demo

```bash
make demo
```

This runs `bash examples/demos/run_demo.sh`, which executes a live contention workload under `liblockscope.so`, writes traces, and prints the analyzer report.

### Inspect Shipped Sample Traces (`examples/traces/`)

Sample traces in `examples/traces/` let you exercise every CLI subcommand immediately without running a workload:

```bash
# List available sample trace directories
ls -1 examples/traces/

# Analyze a sample trace (replace <sample> with a directory in examples/traces/)
lockscope analyze  examples/traces/<sample>
lockscope explain  examples/traces/<sample>
lockscope db       examples/traces/<sample>
lockscope blockers examples/traces/<sample>
lockscope chains   examples/traces/<sample>
lockscope timeline examples/traces/<sample> --locks-only
lockscope missing  examples/traces/<sample>

# Export to JSON, CSV, or Chrome Trace format (open in chrome://tracing or Perfetto)
lockscope export examples/traces/<sample> --format chrome-trace --out /tmp/trace.json
```

---

## 2. Python Integration Demos (`lockscope_py`)

### 2a. Two-Thread Same-Process Contention (`py_demo.py`)

Demonstrates intra-process lock attribution (invisible to `/proc/locks` and eBPF because SQLite arbitrates same-process locks in user space):

```bash
PYTHONPATH=analyzer:integrations/python \
  python3 integrations/python/examples/py_demo.py --dir /tmp/ls_py_mt --hold-s 1.15
```

Inspect the generated trace directory:

```bash
lockscope analyze  /tmp/ls_py_mt/traces/py-demo
lockscope explain  /tmp/ls_py_mt/traces/py-demo
lockscope blockers /tmp/ls_py_mt/traces/py-demo
```

Expected: `victim-writer` wait attributed to `holder-writer` (same PID, distinct `conn_no` and `tid`), classified as `long_write_transaction` with `model_divergence: 0`.

### 2b. Multi-Process Contention (`mp_demo.py` — `spawn` and `fork`)

Exercises cross-process `CLOCK_MONOTONIC` merging and `pthread_atfork` child recorder re-initialization:

```bash
# Using multiprocessing 'spawn'
PYTHONPATH=analyzer:integrations/python \
  python3 integrations/python/examples/mp_demo.py --start-method spawn --dir /tmp/ls_py_mp_spawn

# Using multiprocessing 'fork' (parent installs shim before fork)
PYTHONPATH=analyzer:integrations/python \
  python3 integrations/python/examples/mp_demo.py --start-method fork --dir /tmp/ls_py_mp_fork
```

Inspect the cross-process trace:

```bash
lockscope db      /tmp/ls_py_mp_spawn/traces/mp-demo
lockscope explain /tmp/ls_py_mp_spawn/traces/mp-demo
```

### 2c. Zero-Code Instrumentation via `sitecustomize`

Instrument an **unmodified** Python script that only imports stdlib `sqlite3` (no `import lockscope_py`):

```bash
PYTHONPATH=integrations/python python3 -m lockscope_py.launcher \
  --dir /tmp/ls_zero_code --run-id demo1 -- \
  -c '
import sqlite3
c = sqlite3.connect("/tmp/ls_zero_code.db")
c.execute("CREATE TABLE IF NOT EXISTS t(x INT)")
c.execute("INSERT INTO t VALUES (1)")
c.commit()
c.close()
'

lockscope db       /tmp/ls_zero_code/demo1
lockscope timeline /tmp/ls_zero_code/demo1 --locks-only
```

---

## 3. Java Integration Demos (`sqlite-jdbc`)

Requires OpenJDK 21. `integrations/java/run.sh` automatically fetches `sqlite-jdbc-3.55.0.0.jar` via `integrations/java/fetch-driver.sh` if not already present.

### Quick Java Demo (`TwoThreadDemo`)

```bash
bash integrations/java/run.sh --demo
```

### Full Java Test Suite (`TwoThreadDemo` + `TwoJvmDemo` + Default VFS Mode)

```bash
make test-java
```

### Running `TwoThreadDemo` and `TwoJvmDemo` Directly

```bash
CP="integrations/java/build:integrations/java/lib/sqlite-jdbc-3.55.0.0.jar"

# 1. Two threads inside one JVM (URI ?vfs=lockscope mode)
LOCKSCOPE_MODE=record LOCKSCOPE_DIR=/tmp/ls_java_traces LOCKSCOPE_RUN_ID=two_thread \
  LOCKSCOPE_DEFAULT_VFS=0 \
  java -cp "$CP" TwoThreadDemo "$PWD/build/liblockscope.so" /tmp/ls_java_t1.db true

lockscope explain /tmp/ls_java_traces/two_thread

# 2. Two separate JVM processes (LOCKSCOPE_DEFAULT_VFS=1)
LOCKSCOPE_MODE=record LOCKSCOPE_DIR=/tmp/ls_java_traces LOCKSCOPE_RUN_ID=two_jvm \
  LOCKSCOPE_DEFAULT_VFS=1 \
  java -cp "$CP" TwoJvmDemo "$PWD/build/liblockscope.so" /tmp/ls_java_t2.db

lockscope db      /tmp/ls_java_traces/two_jvm
lockscope explain /tmp/ls_java_traces/two_jvm
```

Expected: `TwoJvmDemo` produces two distinct `proc_id`s, attributes the blocked write to `jvm-holder`, and reports `model_divergence: 0`.

---

## 4. WAL Checkpoint Starvation Walkthrough (`S07`)

Reproduce a long-lived WAL reader pinning a `READ(k)` slot and starving a `PRAGMA wal_checkpoint(RESTART)` / `TRUNCATE` checkpointer, corroborated by read-only WAL-index peeks (`mxFrame`, `nBackfill`, `aReadMark[]`):

```bash
# Run scenario S07 from the ground-truth harness
PYTHONPATH=analyzer:. python3 harness/run_scenarios.py \
  --scenarios s07 --seed 1 --out-dir /tmp/ls_wal_demo

# Analyze and inspect observed facts vs inferences
lockscope analyze  /tmp/ls_wal_demo/s07_wal_s1
lockscope explain  /tmp/ls_wal_demo/s07_wal_s1
lockscope chains   /tmp/ls_wal_demo/s07_wal_s1
lockscope evaluate /tmp/ls_wal_demo/s07_wal_s1
```

Expected: `wal_checkpoint_starvation` finding with `high` confidence, citing both the failed `EXCLUSIVE` attempt on `READ(k)` by the checkpointer and the `wal_peek` evidence (`nBackfill < mxFrame`), plus `blocker_exact=100.00%` and `cause=100.00%` from `lockscope evaluate`.

---

## 5. `SIGKILL` Crash Recovery Walkthrough (`lockscope recover`)

By default (`LOCKSCOPE_RING_FILE=1`), LockScope maps its MPSC ring to `proc-<proc_id>.ring`. If a process is killed with `SIGKILL` before the flusher thread drains the ring, dirty pages survive in the Linux kernel page cache and can be salvaged offline.

### Run the C Crash-Recovery Unit Test

```bash
make test-c T=crash
```

### Interactive `SIGKILL` + `lockscope recover` Walkthrough

```bash
# 1. Start a Python process with a long flush interval (60s) and SIGKILL it
#    immediately after performing SQLite writes so events remain only in proc-*.ring:
rm -rf /tmp/ls_crash_demo
mkdir -p /tmp/ls_crash_demo

PYTHONPATH=integrations/python \
LOCKSCOPE_MODE=record \
LOCKSCOPE_DIR=/tmp/ls_crash_demo \
LOCKSCOPE_RUN_ID=sigkill1 \
LOCKSCOPE_FLUSH_MS=60000 \
LOCKSCOPE_RING_FILE=1 \
python3 -c '
import os, signal, lockscope_py
lockscope_py.install(trace_dir="/tmp/ls_crash_demo", run_id="sigkill1")
c = lockscope_py.connect("/tmp/ls_crash_demo/crash.db", tag="doomed-writer")
c.execute("CREATE TABLE IF NOT EXISTS t(x INT)")
c.execute("INSERT INTO t VALUES (42)")
c.commit()
os.kill(os.getpid(), signal.SIGKILL)
' || true

# 2. Verify proc-*.ring was left behind on disk
ls -la /tmp/ls_crash_demo/sigkill1/

# 3. Salvage unflushed events into proc-<proc_id>.recovered.jsonl
lockscope recover /tmp/ls_crash_demo/sigkill1

# 4. Analyze the recovered trace and inspect integrity notes
lockscope missing  /tmp/ls_crash_demo/sigkill1
lockscope timeline /tmp/ls_crash_demo/sigkill1 --locks-only
```

`lockscope recover` scans every cell in `proc-<proc_id>.ring` whose Vyukov turn counter satisfies `(turn - 1) >= flushed_upto`, sorts them by `seq`, and writes `proc-<proc_id>.recovered.jsonl` with `recovered: true`. Subsequent `lockscope analyze` runs ingest recovered files automatically.
