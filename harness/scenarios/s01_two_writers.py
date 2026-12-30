"""S01: Two conflicting writers (rollback & WAL variants).

Worker A holds a write lock with an active INSERT loop (~1.1s).
Worker B attempts a write with busy_timeout=2500ms, waiting on A.
GT: blocker=worker-A, cause=long_write_transaction.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from harness.common import EventPipe, RunContext
from harness.scenarios._helpers import DEFAULT_LIB, init_db, spawn_inline_worker

HOLDER_CODE = r"""
import os, sys, time
from harness.common import EventPipe
from harness.scenarios._helpers import active_write_loop, open_instrumented

db_path, hold_s, w_fd, r_fd = sys.argv[1], float(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
tx = EventPipe(r_fd=None, w_fd=w_fd)
rx = EventPipe(r_fd=r_fd, w_fd=None)

conn = open_instrumented(db_path, "worker-A", busy_timeout_ms=2500)
conn.execute("BEGIN IMMEDIATE")
conn.execute("INSERT INTO items(worker, val, pad) VALUES ('worker-A', 1, 'start')")
tx.send({"event": "holding", "pid": os.getpid()})
active_write_loop(conn, "worker-A", hold_s)
conn.execute("COMMIT")
conn.close()
tx.send({"event": "committed", "pid": os.getpid()})
rx.recv(timeout_s=10.0)
"""

VICTIM_CODE = r"""
import os, sqlite3, sys, time
from harness.common import EventPipe
from harness.scenarios._helpers import open_instrumented

db_path, busy_ms, r_fd, w_fd = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
rx = EventPipe(r_fd=r_fd, w_fd=None)
tx = EventPipe(r_fd=None, w_fd=w_fd)

conn = open_instrumented(db_path, "worker-B", busy_timeout_ms=busy_ms)
rx.recv(timeout_s=10.0)  # wait for A holding
t0 = time.monotonic_ns()
conn.execute("BEGIN IMMEDIATE")
conn.execute("INSERT INTO items(worker, val, pad) VALUES ('worker-B', 2, 'after_wait')")
conn.execute("COMMIT")
t1 = time.monotonic_ns()
conn.close()
tx.send({"event": "done", "pid": os.getpid(), "wait_ms": (t1 - t0) / 1e6})
"""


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

    with RunContext(run_id=f"s01_{variant}_s{seed}", base_dir=out_dir, seed=seed) as ctx:
        init_db(ctx.db_path, journal_mode=jmode)
        ctx.gt.log_run(
            scenario="s01_two_writers",
            variant=variant,
            seed=seed,
            db_path=ctx.db_path,
            journal_mode=jmode,
            expected={"cause": "long_write_transaction", "blocker": "worker-A"},
        )

        a_to_coord = EventPipe()
        coord_to_a = EventPipe()
        coord_to_b = EventPipe()
        b_to_coord = EventPipe()

        p_a = spawn_inline_worker(
            HOLDER_CODE,
            [str(ctx.db_path), str(hold_s), str(a_to_coord.w_fd), str(coord_to_a.r_fd)],
            ctx.trace_dir,
            pass_fds=(a_to_coord.w_fd, coord_to_a.r_fd),
        )
        p_b = spawn_inline_worker(
            VICTIM_CODE,
            [str(ctx.db_path), str(busy_ms), str(coord_to_b.r_fd), str(b_to_coord.w_fd)],
            ctx.trace_dir,
            pass_fds=(coord_to_b.r_fd, b_to_coord.w_fd),
        )
        ctx._procs.extend([p_a, p_b])

        ctx.gt.log_worker(worker="A", pid=p_a.pid, role="holder", conn_label="worker-A")
        ctx.gt.log_worker(worker="B", pid=p_b.pid, role="victim", conn_label="worker-B")

        msg_a = a_to_coord.recv(timeout_s=15.0)
        assert msg_a["event"] == "holding"
        ctx.gt.log_step(worker="A", op="hold_start", sql="BEGIN IMMEDIATE")

        coord_to_b.send({"event": "go"})
        ctx.gt.log_step(worker="B", op="attempt_write", sql="BEGIN IMMEDIATE")

        msg_commit = a_to_coord.recv(timeout_s=15.0)
        assert msg_commit["event"] == "committed"
        ctx.gt.log_step(worker="A", op="commit")

        msg_b = b_to_coord.recv(timeout_s=15.0)
        assert msg_b["event"] == "done"
        ctx.gt.log_step(worker="B", op="attempt_ok")
        coord_to_a.send({"event": "exit"})

        ctx.gt.log_expect_wait(
            victim="worker-B",
            blockers=["worker-A"],
            blocker_kind="conn",
            cause="long_write_transaction",
            min_wait_ms=max(100, int(500 * scale)),
            severity_expected="warning",
        )

        results = ctx.wait_all(timeout_s=30.0)
        for p in (a_to_coord, coord_to_a, coord_to_b, b_to_coord):
            p.close()
        for rc, out, err in results:
            if rc != 0:
                raise RuntimeError(f"s01 worker failed rc={rc}: {err}")
        return ctx.run_dir
