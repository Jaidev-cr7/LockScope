#!/usr/bin/env python3
"""LockScope benchmark workloads W1–W6 across configurations B0–B5 (T5-03).

Configurations:
  B0: baseline     — un-shimmed SQLite (liblockscope.so not loaded)
  B1: passthrough  — LOCKSCOPE_MODE=passthrough
  B3: record       — LOCKSCOPE_MODE=record, LOCKSCOPE_WAL_PEEK=0
  B4: wal_peek     — LOCKSCOPE_MODE=record, LOCKSCOPE_WAL_PEEK=1
  B5: lock_only    — LOCKSCOPE_MODE=record, LOCKSCOPE_LOCK_ONLY=1

Workloads:
  W1: read_only           — 4 reader threads, WAL mode
  W2: single_writer_auto  — 1 writer autocommit INSERTs, WAL mode
  W3: batched_writes      — 1 writer, 50-row batched transactions, WAL mode
  W4: mixed_90_10         — 4 threads, 90% SELECT / 10% INSERT, WAL mode
  W5: high_contention_8w  — 8 contending writer threads, WAL mode, busy_timeout=5000
  W6: readers_plus_ckpt   — 3 readers + 1 writer + periodic PASSIVE checkpoint, WAL mode
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LIB = ROOT / "build" / "liblockscope.so"

CONFIGS: dict[str, dict[str, str]] = {
    "B0": {"LOCKSCOPE_MODE": "off"},
    "B1": {"LOCKSCOPE_MODE": "passthrough", "LOCKSCOPE_DEFAULT_VFS": "1"},
    "B3": {
        "LOCKSCOPE_MODE": "record",
        "LOCKSCOPE_DEFAULT_VFS": "1",
        "LOCKSCOPE_WAL_PEEK": "0",
        "LOCKSCOPE_LOCK_ONLY": "0",
        "LOCKSCOPE_RING_FILE": "0",
        "LOCKSCOPE_FLUSH_MS": "5",
    },
    "B4": {
        "LOCKSCOPE_MODE": "record",
        "LOCKSCOPE_DEFAULT_VFS": "1",
        "LOCKSCOPE_WAL_PEEK": "1",
        "LOCKSCOPE_LOCK_ONLY": "0",
        "LOCKSCOPE_RING_FILE": "0",
        "LOCKSCOPE_FLUSH_MS": "5",
    },
    "B5": {
        "LOCKSCOPE_MODE": "record",
        "LOCKSCOPE_DEFAULT_VFS": "1",
        "LOCKSCOPE_WAL_PEEK": "0",
        "LOCKSCOPE_LOCK_ONLY": "1",
        "LOCKSCOPE_RING_FILE": "0",
        "LOCKSCOPE_FLUSH_MS": "5",
    },
}

WORKLOAD_NAMES = (
    "W1_read_only",
    "W2_single_writer_auto",
    "W3_batched_writes",
    "W4_mixed_90_10",
    "W5_high_contention_8w",
    "W6_readers_plus_ckpt",
)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def _setup_db(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("CREATE TABLE kv(k INTEGER PRIMARY KEY, v INTEGER, pad TEXT)")
    conn.execute("BEGIN")
    conn.executemany(
        "INSERT INTO kv VALUES (?, ?, ?)",
        [(i, i * 10, "p" * 48) for i in range(1, 501)],
    )
    conn.execute("COMMIT")
    conn.close()


def _load_extension_if_needed(config_id: str, lib_path: Path) -> None:
    if config_id == "B0":
        return
    boot = sqlite3.connect(":memory:")
    boot.enable_load_extension(True)
    boot.load_extension(str(lib_path))
    boot.close()


def _open_conn(db_path: Path, busy_ms: int = 5000) -> sqlite3.Connection:
    c = sqlite3.connect(str(db_path), timeout=busy_ms / 1000.0, isolation_level=None)
    c.execute(f"PRAGMA busy_timeout={busy_ms}")
    c.execute("PRAGMA synchronous=NORMAL")
    return c


def run_workload(workload: str, config_id: str, duration_s: float, db_path: Path, lib_path: Path) -> dict[str, Any]:
    _setup_db(db_path)
    _load_extension_if_needed(config_id, lib_path)

    latencies_us: list[float] = []
    lat_lock = threading.Lock()
    ops_total = 0
    errors_total = 0
    stop = threading.Event()
    deadline = time.monotonic() + duration_s

    def record_batch(local_lats: list[float], local_ops: int, local_errs: int) -> None:
        nonlocal ops_total, errors_total
        with lat_lock:
            ops_total += local_ops
            errors_total += local_errs
            # Cap stored latency samples per worker to keep memory bounded
            if len(latencies_us) < 200_000:
                latencies_us.extend(local_lats[:50_000])

    def run_threads(targets: list[tuple[Any, tuple[Any, ...]]]) -> None:
        threads = [threading.Thread(target=fn, args=args) for fn, args in targets]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=max(10.0, duration_s * 5))

    t_wall_start = time.monotonic()

    if workload == "W1_read_only":
        def reader(idx: int) -> None:
            c = _open_conn(db_path)
            lats: list[float] = []
            ops = 0
            k = (idx * 37) % 500 + 1
            while time.monotonic() < deadline:
                t0 = time.monotonic_ns()
                c.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
                lats.append((time.monotonic_ns() - t0) / 1e3)
                ops += 1
                k = (k % 500) + 1
            c.close()
            record_batch(lats, ops, 0)

        run_threads([(reader, (i,)) for i in range(4)])

    elif workload == "W2_single_writer_auto":
        c = _open_conn(db_path)
        lats: list[float] = []
        ops = 0
        while time.monotonic() < deadline:
            t0 = time.monotonic_ns()
            c.execute("UPDATE kv SET v = v + 1 WHERE k = ?", ((ops % 500) + 1,))
            lats.append((time.monotonic_ns() - t0) / 1e3)
            ops += 1
        c.close()
        record_batch(lats, ops, 0)

    elif workload == "W3_batched_writes":
        c = _open_conn(db_path)
        lats = []
        ops = 0
        while time.monotonic() < deadline:
            t0 = time.monotonic_ns()
            c.execute("BEGIN IMMEDIATE")
            for j in range(50):
                c.execute("UPDATE kv SET v = v + 1 WHERE k = ?", (((ops * 50 + j) % 500) + 1,))
            c.execute("COMMIT")
            lats.append((time.monotonic_ns() - t0) / 1e3)
            ops += 50
        c.close()
        record_batch(lats, ops, 0)

    elif workload == "W4_mixed_90_10":
        def mixed(idx: int) -> None:
            c = _open_conn(db_path)
            lats: list[float] = []
            ops = 0
            errs = 0
            while time.monotonic() < deadline:
                t0 = time.monotonic_ns()
                try:
                    if ops % 10 == 0:
                        c.execute("UPDATE kv SET v = v + 1 WHERE k = ?", (((ops + idx) % 500) + 1,))
                    else:
                        c.execute("SELECT v FROM kv WHERE k = ?", (((ops + idx) % 500) + 1,)).fetchone()
                    lats.append((time.monotonic_ns() - t0) / 1e3)
                    ops += 1
                except sqlite3.OperationalError:
                    errs += 1
            c.close()
            record_batch(lats, ops, errs)

        run_threads([(mixed, (i,)) for i in range(4)])

    elif workload == "W5_high_contention_8w":
        def contender(idx: int) -> None:
            c = _open_conn(db_path, busy_ms=5000)
            lats: list[float] = []
            ops = 0
            errs = 0
            while time.monotonic() < deadline:
                t0 = time.monotonic_ns()
                try:
                    c.execute("BEGIN IMMEDIATE")
                    c.execute("UPDATE kv SET v = v + 1 WHERE k = ?", (((ops + idx) % 500) + 1,))
                    c.execute("COMMIT")
                    lats.append((time.monotonic_ns() - t0) / 1e3)
                    ops += 1
                except sqlite3.OperationalError:
                    errs += 1
                    try:
                        c.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
            c.close()
            record_batch(lats, ops, errs)

        run_threads([(contender, (i,)) for i in range(8)])

    elif workload == "W6_readers_plus_ckpt":
        def reader_w6(idx: int) -> None:
            c = _open_conn(db_path)
            lats: list[float] = []
            ops = 0
            while not stop.is_set() and time.monotonic() < deadline:
                t0 = time.monotonic_ns()
                c.execute("SELECT sum(v) FROM kv WHERE k <= 50").fetchone()
                lats.append((time.monotonic_ns() - t0) / 1e3)
                ops += 1
            c.close()
            record_batch(lats, ops, 0)

        def writer_ckpt() -> None:
            c = _open_conn(db_path)
            lats: list[float] = []
            ops = 0
            while time.monotonic() < deadline:
                t0 = time.monotonic_ns()
                c.execute("UPDATE kv SET v = v + 1 WHERE k = ?", ((ops % 500) + 1,))
                if ops > 0 and ops % 100 == 0:
                    c.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
                lats.append((time.monotonic_ns() - t0) / 1e3)
                ops += 1
            stop.set()
            c.close()
            record_batch(lats, ops, 0)

        run_threads([(reader_w6, (i,)) for i in range(3)] + [(writer_ckpt, ())])

    else:
        raise ValueError(f"Unknown workload: {workload!r}")

    wall_s = max(1e-6, time.monotonic() - t_wall_start)
    latencies_us.sort()
    return {
        "workload": workload,
        "config": config_id,
        "wall_s": round(wall_s, 4),
        "ops": ops_total,
        "ops_per_s": round(ops_total / wall_s, 2),
        "errors": errors_total,
        "p50_us": round(_percentile(latencies_us, 50.0), 2),
        "p95_us": round(_percentile(latencies_us, 95.0), 2),
        "p99_us": round(_percentile(latencies_us, 99.0), 2),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a single LockScope benchmark cell.")
    parser.add_argument("--workload", required=True, choices=WORKLOAD_NAMES)
    parser.add_argument("--config", required=True, choices=sorted(CONFIGS))
    parser.add_argument("--duration", type=float, default=1.0)
    parser.add_argument("--lib", type=Path, default=DEFAULT_LIB)
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory() as tmp:
        res = run_workload(args.workload, args.config, args.duration, Path(tmp) / "bench.db", args.lib)
    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
