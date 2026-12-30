"""S02: Same-process multi-thread connection contention.

Two threads inside ONE process open distinct connections (worker-A, worker-B).
Conn A holds a write lock with an active INSERT loop (~1.1s); Conn B contends.
GT: blocker=worker-A (same PID, distinct conn_tag), cause=long_write_transaction.
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

from harness.common import GroundTruthLogger, RunContext
from harness.scenarios._helpers import (
    active_write_loop,
    init_db,
    open_instrumented,
    run_in_subprocess,
)


def _body(db_path: str, gt_path: str, hold_s: float, busy_ms: int) -> None:
    gt = GroundTruthLogger(gt_path)
    holding = threading.Event()
    errors: list[BaseException] = []

    def thread_a() -> None:
        try:
            conn = open_instrumented(db_path, "worker-A", busy_timeout_ms=busy_ms)
            gt.log_worker(
                worker="A",
                pid=os.getpid(),
                tid=threading.get_native_id(),
                role="holder",
                conn_label="worker-A",
            )
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT INTO items(worker, val, pad) VALUES ('worker-A', 1, 'mt')")
            gt.log_step(worker="A", op="hold_start", sql="BEGIN IMMEDIATE")
            holding.set()
            active_write_loop(conn, "worker-A", hold_s)
            conn.execute("COMMIT")
            gt.log_step(worker="A", op="commit")
            conn.close()
        except BaseException as exc:
            errors.append(exc)
            holding.set()

    def thread_b() -> None:
        try:
            conn = open_instrumented(db_path, "worker-B", busy_timeout_ms=busy_ms)
            gt.log_worker(
                worker="B",
                pid=os.getpid(),
                tid=threading.get_native_id(),
                role="victim",
                conn_label="worker-B",
            )
            holding.wait(timeout=10.0)
            gt.log_step(worker="B", op="attempt_write", sql="BEGIN IMMEDIATE")
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT INTO items(worker, val, pad) VALUES ('worker-B', 2, 'mt')")
            conn.execute("COMMIT")
            gt.log_step(worker="B", op="attempt_ok")
            conn.close()
        except BaseException as exc:
            errors.append(exc)

    ta = threading.Thread(target=thread_a, name="holder-A")
    tb = threading.Thread(target=thread_b, name="victim-B")
    ta.start()
    tb.start()
    ta.join(timeout=25.0)
    tb.join(timeout=25.0)
    gt.close()
    if errors:
        raise errors[0]


def run(
    out_dir: Path,
    *,
    seed: int = 1,
    variant: str = "wal",
    scale: float = 1.0,
) -> Path:
    jmode = "WAL" if variant.lower() == "wal" else "DELETE"
    hold_s = max(0.25, 1.15 * scale)
    busy_ms = max(1000, int(2500 * scale))

    with RunContext(run_id=f"s02_{variant}_s{seed}", base_dir=out_dir, seed=seed) as ctx:
        init_db(ctx.db_path, journal_mode=jmode)
        ctx.gt.log_run(
            scenario="s02_mt_same_process",
            variant=variant,
            seed=seed,
            db_path=ctx.db_path,
            journal_mode=jmode,
            expected={"cause": "long_write_transaction", "blocker": "worker-A"},
        )
        ctx.gt.close()

        rc, out, err = run_in_subprocess(
            "harness.scenarios.s02_mt_same_process",
            "_body",
            {
                "db_path": str(ctx.db_path),
                "gt_path": str(ctx.gt_path),
                "hold_s": hold_s,
                "busy_ms": busy_ms,
            },
            ctx.trace_dir,
        )
        if rc != 0:
            raise RuntimeError(f"s02 failed rc={rc}: {err}")

        with GroundTruthLogger(ctx.gt_path) as gt:
            gt.log_expect_wait(
                victim="worker-B",
                blockers=["worker-A"],
                blocker_kind="conn",
                cause="long_write_transaction",
                min_wait_ms=max(100, int(500 * scale)),
                severity_expected="warning",
            )
        return ctx.run_dir
