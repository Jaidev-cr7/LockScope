"""S03: Multi-process contention (3 processes: 1 writer + 2 contenders).

Writer A holds write lock with active INSERT loop (~1.15s) while B and C contend.
GT: both worker-B and worker-C blocked by worker-A, cause=long_write_transaction.
"""

from __future__ import annotations

from pathlib import Path

from harness.common import EventPipe, RunContext
from harness.scenarios._helpers import init_db, spawn_inline_worker

HOLDER_CODE = r"""
import os, sys
from harness.common import EventPipe
from harness.scenarios._helpers import active_write_loop, open_instrumented

db_path, hold_s, w_fd, r_fd = sys.argv[1], float(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
tx = EventPipe(r_fd=None, w_fd=w_fd)
rx = EventPipe(r_fd=r_fd, w_fd=None)

conn = open_instrumented(db_path, "worker-A", busy_timeout_ms=4000)
conn.execute("BEGIN IMMEDIATE")
conn.execute("INSERT INTO items(worker, val, pad) VALUES ('worker-A', 1, 'mp')")
tx.send({"event": "holding", "pid": os.getpid()})
active_write_loop(conn, "worker-A", hold_s)
conn.execute("COMMIT")
conn.close()
tx.send({"event": "committed"})
rx.recv(timeout_s=10.0)
"""

CONTENDER_CODE = r"""
import os, sys, time
from harness.common import EventPipe
from harness.scenarios._helpers import open_instrumented

db_path, tag, busy_ms, r_fd, w_fd = (
    sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
)
rx = EventPipe(r_fd=r_fd, w_fd=None)
tx = EventPipe(r_fd=None, w_fd=w_fd)

conn = open_instrumented(db_path, tag, busy_timeout_ms=busy_ms)
rx.recv(timeout_s=10.0)
t0 = time.monotonic_ns()
conn.execute("BEGIN IMMEDIATE")
conn.execute("INSERT INTO items(worker, val, pad) VALUES (?, 2, 'mp')", (tag,))
conn.execute("COMMIT")
t1 = time.monotonic_ns()
conn.close()
tx.send({"event": "done", "tag": tag, "wait_ms": (t1 - t0) / 1e6})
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
    busy_ms = max(1500, int(4000 * scale))

    with RunContext(run_id=f"s03_{variant}_s{seed}", base_dir=out_dir, seed=seed) as ctx:
        init_db(ctx.db_path, journal_mode=jmode)
        ctx.gt.log_run(
            scenario="s03_multi_process",
            variant=variant,
            seed=seed,
            db_path=ctx.db_path,
            journal_mode=jmode,
            expected={"cause": "long_write_transaction", "blocker": "worker-A"},
        )

        a_to_c, c_to_a = EventPipe(), EventPipe()
        c_to_b, b_to_c = EventPipe(), EventPipe()
        c_to_d, d_to_c = EventPipe(), EventPipe()

        p_a = spawn_inline_worker(
            HOLDER_CODE,
            [str(ctx.db_path), str(hold_s), str(a_to_c.w_fd), str(c_to_a.r_fd)],
            ctx.trace_dir,
            pass_fds=(a_to_c.w_fd, c_to_a.r_fd),
        )
        p_b = spawn_inline_worker(
            CONTENDER_CODE,
            [str(ctx.db_path), "worker-B", str(busy_ms), str(c_to_b.r_fd), str(b_to_c.w_fd)],
            ctx.trace_dir,
            pass_fds=(c_to_b.r_fd, b_to_c.w_fd),
        )
        p_c = spawn_inline_worker(
            CONTENDER_CODE,
            [str(ctx.db_path), "worker-C", str(busy_ms), str(c_to_d.r_fd), str(d_to_c.w_fd)],
            ctx.trace_dir,
            pass_fds=(c_to_d.r_fd, d_to_c.w_fd),
        )
        ctx._procs.extend([p_a, p_b, p_c])

        ctx.gt.log_worker(worker="A", pid=p_a.pid, role="holder", conn_label="worker-A")
        ctx.gt.log_worker(worker="B", pid=p_b.pid, role="victim", conn_label="worker-B")
        ctx.gt.log_worker(worker="C", pid=p_c.pid, role="victim", conn_label="worker-C")

        assert a_to_c.recv(timeout_s=15.0)["event"] == "holding"
        ctx.gt.log_step(worker="A", op="hold_start", sql="BEGIN IMMEDIATE")

        c_to_b.send({"event": "go"})
        c_to_d.send({"event": "go"})
        ctx.gt.log_step(worker="B", op="attempt_write", sql="BEGIN IMMEDIATE")
        ctx.gt.log_step(worker="C", op="attempt_write", sql="BEGIN IMMEDIATE")

        assert a_to_c.recv(timeout_s=15.0)["event"] == "committed"
        ctx.gt.log_step(worker="A", op="commit")
        assert b_to_c.recv(timeout_s=15.0)["event"] == "done"
        assert d_to_c.recv(timeout_s=15.0)["event"] == "done"
        c_to_a.send({"event": "exit"})

        for victim in ("worker-B", "worker-C"):
            ctx.gt.log_expect_wait(
                victim=victim,
                blockers=["worker-A"],
                blocker_kind="conn",
                cause="long_write_transaction",
                min_wait_ms=max(100, int(500 * scale)),
                severity_expected="warning",
            )

        results = ctx.wait_all(timeout_s=30.0)
        for p in (a_to_c, c_to_a, c_to_b, b_to_c, c_to_d, d_to_c):
            p.close()
        for rc, out, err in results:
            if rc != 0:
                raise RuntimeError(f"s03 worker failed rc={rc}: {err}")
        return ctx.run_dir
