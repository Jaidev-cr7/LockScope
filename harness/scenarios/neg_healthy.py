"""Healthy negative workloads N1–N9 (TEST_PLAN.md §4).

Every workload here is healthy and logs `gt_expect_none` (0 findings >= warning).
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

from harness.common import GroundTruthLogger, RunContext
from harness.scenarios._helpers import init_db, open_instrumented, run_in_subprocess


def _body_n1(db_path: str, gt_path: str) -> None:
    """N1: WAL multi-reader + single writer fine-grained commits."""
    stop = threading.Event()
    errors: list[BaseException] = []

    def reader(idx: int) -> None:
        try:
            c = open_instrumented(db_path, f"n1-reader-{idx}", busy_timeout_ms=5000)
            while not stop.is_set():
                c.execute("SELECT count(*) FROM items").fetchone()
                time.sleep(0.005)
            c.close()
        except BaseException as exc:
            errors.append(exc)

    def writer() -> None:
        try:
            c = open_instrumented(db_path, "n1-writer", busy_timeout_ms=5000)
            for i in range(40):
                c.execute("BEGIN IMMEDIATE")
                c.execute("INSERT INTO items(worker, val, pad) VALUES ('n1-w', ?, 'ok')", (i,))
                c.execute("COMMIT")
            c.close()
        except BaseException as exc:
            errors.append(exc)
        finally:
            stop.set()

    threads = [threading.Thread(target=reader, args=(i,)) for i in range(3)]
    wt = threading.Thread(target=writer)
    for t in threads:
        t.start()
    wt.start()
    wt.join(timeout=20.0)
    for t in threads:
        t.join(timeout=20.0)
    if errors:
        raise errors[0]


def _body_n2(db_path: str, gt_path: str) -> None:
    """N2: Short rollback txns (< 30ms holds) with busy_timeout."""
    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def worker(idx: int) -> None:
        try:
            c = open_instrumented(db_path, f"n2-w{idx}", busy_timeout_ms=5000)
            barrier.wait(timeout=10.0)
            for i in range(15):
                c.execute("BEGIN IMMEDIATE")
                c.execute("INSERT INTO items(worker, val, pad) VALUES (?, ?, 'short')", (f"n2-{idx}", i))
                time.sleep(0.005)
                c.execute("COMMIT")
            c.close()
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20.0)
    if errors:
        raise errors[0]


def _body_n3(db_path: str, gt_path: str) -> None:
    """N3: Readers only (4 concurrent readers)."""
    barrier = threading.Barrier(4)
    errors: list[BaseException] = []

    def reader(idx: int) -> None:
        try:
            c = open_instrumented(db_path, f"n3-r{idx}", busy_timeout_ms=5000)
            barrier.wait(timeout=10.0)
            for _ in range(20):
                c.execute("BEGIN")
                c.execute("SELECT count(*) FROM items").fetchone()
                time.sleep(0.005)
                c.execute("COMMIT")
            c.close()
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=reader, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20.0)
    if errors:
        raise errors[0]


def _body_n4(db_path: str, gt_path: str) -> None:
    """N4: Writer + PASSIVE checkpoint with no readers."""
    c = open_instrumented(db_path, "n4-writer", busy_timeout_ms=5000)
    c.execute("BEGIN IMMEDIATE")
    for i in range(30):
        c.execute("INSERT INTO items(worker, val, pad) VALUES ('n4', ?, 'ckpt')", (i,))
    c.execute("COMMIT")
    c.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
    c.close()


def _body_n5(db_path: str, gt_path: str) -> None:
    """N5: Idle WAL connections (DMS byte held, no active txn)."""
    conns = [open_instrumented(db_path, f"n5-idle-{i}", busy_timeout_ms=5000) for i in range(3)]
    for c in conns:
        c.execute("SELECT count(*) FROM items").fetchone()
    time.sleep(0.15)
    for c in conns:
        c.close()


def _body_n6(db_path: str, gt_path: str) -> None:
    """N6: Close-time tentative probe (closing one WAL conn while another stays open)."""
    c1 = open_instrumented(db_path, "n6-c1", busy_timeout_ms=5000)
    c2 = open_instrumented(db_path, "n6-c2", busy_timeout_ms=5000)
    c1.execute("INSERT INTO items(worker, val, pad) VALUES ('n6', 1, 'probe')")
    c2.execute("SELECT count(*) FROM items").fetchone()
    c1.close()  # triggers SQLite WAL close-time exclusive recovery/cleanup probe
    c2.execute("SELECT count(*) FROM items").fetchone()
    c2.close()


def _body_n7(db_path: str, gt_path: str, hold_s: float) -> None:
    """N7: Long-lived WAL reader (1s) with NO writers and NO checkpointer."""
    c = open_instrumented(db_path, "n7-long-reader", busy_timeout_ms=5000)
    c.execute("BEGIN")
    c.execute("SELECT count(*) FROM items").fetchone()
    time.sleep(hold_s)
    c.execute("COMMIT")
    c.close()


def _body_n8(db_path: str, gt_path: str, cycles: int) -> None:
    """N8: Rapid connection open/close (100 cycles, address reuse)."""
    for i in range(cycles):
        c = open_instrumented(db_path, f"n8-c{i}", busy_timeout_ms=5000)
        c.execute("SELECT count(*) FROM items").fetchone()
        c.close()


def _body_n9(db_path: str, gt_path: str) -> None:
    """N9: Sequential non-overlapping writers."""
    for i in range(5):
        c = open_instrumented(db_path, f"n9-w{i}", busy_timeout_ms=5000)
        c.execute("BEGIN IMMEDIATE")
        c.execute("INSERT INTO items(worker, val, pad) VALUES (?, ?, 'seq')", (f"n9-w{i}", i))
        c.execute("COMMIT")
        c.close()


NEG_SPECS: dict[str, tuple[str, str, str]] = {
    "n1": ("WAL", "_body_n1", "WAL multi-reader + single writer fine-grained commits"),
    "n2": ("DELETE", "_body_n2", "Short rollback txns (<30ms) with busy_timeout"),
    "n3": ("DELETE", "_body_n3", "Readers only (4 concurrent readers)"),
    "n4": ("WAL", "_body_n4", "Writer + PASSIVE checkpoint with no readers"),
    "n5": ("WAL", "_body_n5", "Idle WAL connections (DMS byte held, no active txn)"),
    "n6": ("WAL", "_body_n6", "Close-time tentative WAL probe"),
    "n7": ("WAL", "_body_n7", "Long-lived WAL reader with no writers and no checkpointer"),
    "n8": ("WAL", "_body_n8", "Rapid connection open/close (100 cycles, address reuse)"),
    "n9": ("DELETE", "_body_n9", "Sequential non-overlapping writers"),
}


def run_negative(
    name: str,
    out_dir: Path,
    *,
    seed: int = 1,
    variant: str = "default",
    scale: float = 1.0,
) -> Path:
    key = name.lower()
    if key not in NEG_SPECS:
        raise ValueError(f"Unknown negative workload {name!r}; expected one of {sorted(NEG_SPECS)}")
    jmode, fn_name, reason = NEG_SPECS[key]

    with RunContext(run_id=f"{key}_{variant}_s{seed}", base_dir=out_dir, seed=seed) as ctx:
        init_db(ctx.db_path, journal_mode=jmode)
        ctx.gt.log_run(
            scenario=f"neg_{key}",
            variant=variant,
            seed=seed,
            db_path=ctx.db_path,
            journal_mode=jmode,
            expected={"healthy": True},
        )
        ctx.gt.close()

        kwargs: dict[str, object] = {"db_path": str(ctx.db_path), "gt_path": str(ctx.gt_path)}
        if key == "n7":
            kwargs["hold_s"] = max(0.2, 1.0 * scale)
        elif key == "n8":
            kwargs["cycles"] = max(20, int(100 * scale))

        rc, out, err = run_in_subprocess(
            "harness.scenarios.neg_healthy",
            fn_name,
            kwargs,
            ctx.trace_dir,
        )
        if rc != 0:
            raise RuntimeError(f"neg_{key} failed rc={rc}: {err}")

        with GroundTruthLogger(ctx.gt_path) as gt:
            gt.log_expect_none(reason=reason)
        return ctx.run_dir
