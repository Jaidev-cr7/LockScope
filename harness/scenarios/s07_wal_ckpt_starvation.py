"""S07: WAL checkpoint starvation from old reader.

Reader R holds `BEGIN; SELECT` (~2.3s) in WAL mode.
Writer W commits 150 rows (with wal_autocheckpoint=0 so W does not checkpoint).
Checkpointer C runs `PRAGMA wal_checkpoint(TRUNCATE)` with busy_timeout=3500ms.
GT: victim=worker-C, blockers=[worker-R], cause=wal_checkpoint_starvation.
"""

from __future__ import annotations

from pathlib import Path

from harness.common import EventPipe, RunContext
from harness.scenarios._helpers import init_db, spawn_inline_worker

READER_CODE = r"""
import os, sys, time
from harness.common import EventPipe
from harness.scenarios._helpers import open_instrumented

db_path, hold_s, w_fd, r_fd = sys.argv[1], float(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
tx = EventPipe(r_fd=None, w_fd=w_fd)
rx = EventPipe(r_fd=r_fd, w_fd=None)

conn = open_instrumented(db_path, "worker-R", busy_timeout_ms=3000)
conn.execute("BEGIN")
_ = conn.execute("SELECT count(*) FROM items").fetchone()
tx.send({"event": "reading"})
time.sleep(hold_s)
conn.execute("COMMIT")
conn.close()
tx.send({"event": "reader_done"})
rx.recv(timeout_s=10.0)
"""

WRITER_CODE = r"""
import os, sys
from harness.common import EventPipe
from harness.scenarios._helpers import open_instrumented

db_path, nrows, r_fd, w_fd = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
rx = EventPipe(r_fd=r_fd, w_fd=None)
tx = EventPipe(r_fd=None, w_fd=w_fd)

conn = open_instrumented(db_path, "worker-W", busy_timeout_ms=3000)
conn.execute("PRAGMA wal_autocheckpoint=0")
rx.recv(timeout_s=10.0)
conn.execute("BEGIN IMMEDIATE")
for i in range(nrows):
    conn.execute("INSERT INTO items(worker, val, pad) VALUES ('worker-W', ?, ?)", (i, "w" * 128))
conn.execute("COMMIT")
conn.close()
tx.send({"event": "written"})
"""

CKPT_CODE = r"""
import os, sys, time
from harness.common import EventPipe
from harness.scenarios._helpers import open_instrumented

db_path, busy_ms, r_fd, w_fd = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
rx = EventPipe(r_fd=r_fd, w_fd=None)
tx = EventPipe(r_fd=None, w_fd=w_fd)

conn = open_instrumented(db_path, "worker-C", busy_timeout_ms=busy_ms)
rx.recv(timeout_s=10.0)
t0 = time.monotonic_ns()
row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
t1 = time.monotonic_ns()
conn.close()
tx.send({"event": "ckpt_done", "result": list(row) if row else [], "wait_ms": (t1 - t0) / 1e6})
"""


def run(
    out_dir: Path,
    *,
    seed: int = 1,
    variant: str = "wal",
    scale: float = 1.0,
) -> Path:
    hold_s = max(0.4, 2.3 * scale)
    busy_ms = max(2000, int(3500 * scale))

    with RunContext(run_id=f"s07_{variant}_s{seed}", base_dir=out_dir, seed=seed) as ctx:
        init_db(ctx.db_path, journal_mode="WAL")
        ctx.gt.log_run(
            scenario="s07_wal_ckpt_starvation",
            variant=variant,
            seed=seed,
            db_path=ctx.db_path,
            journal_mode="WAL",
            expected={"cause": "wal_checkpoint_starvation", "blocker": "worker-R"},
        )

        r_to_c, c_to_r = EventPipe(), EventPipe()
        c_to_w, w_to_c = EventPipe(), EventPipe()
        c_to_ck, ck_to_c = EventPipe(), EventPipe()

        p_r = spawn_inline_worker(
            READER_CODE,
            [str(ctx.db_path), str(hold_s), str(r_to_c.w_fd), str(c_to_r.r_fd)],
            ctx.trace_dir,
            pass_fds=(r_to_c.w_fd, c_to_r.r_fd),
        )
        p_w = spawn_inline_worker(
            WRITER_CODE,
            [str(ctx.db_path), "150", str(c_to_w.r_fd), str(w_to_c.w_fd)],
            ctx.trace_dir,
            pass_fds=(c_to_w.r_fd, w_to_c.w_fd),
        )
        p_ck = spawn_inline_worker(
            CKPT_CODE,
            [str(ctx.db_path), str(busy_ms), str(c_to_ck.r_fd), str(ck_to_c.w_fd)],
            ctx.trace_dir,
            pass_fds=(c_to_ck.r_fd, ck_to_c.w_fd),
        )
        ctx._procs.extend([p_r, p_w, p_ck])

        ctx.gt.log_worker(worker="R", pid=p_r.pid, role="reader", conn_label="worker-R")
        ctx.gt.log_worker(worker="W", pid=p_w.pid, role="bystander", conn_label="worker-W")
        ctx.gt.log_worker(worker="C", pid=p_ck.pid, role="checkpointer", conn_label="worker-C")

        assert r_to_c.recv(timeout_s=15.0)["event"] == "reading"
        ctx.gt.log_step(worker="R", op="hold_start", sql="SELECT count(*) FROM items")

        c_to_w.send({"event": "go"})
        assert w_to_c.recv(timeout_s=15.0)["event"] == "written"
        ctx.gt.log_step(worker="W", op="commit")

        c_to_ck.send({"event": "go"})
        ctx.gt.log_step(worker="C", op="attempt_write", sql="PRAGMA wal_checkpoint(TRUNCATE)")

        assert r_to_c.recv(timeout_s=20.0)["event"] == "reader_done"
        ctx.gt.log_step(worker="R", op="hold_end")

        assert ck_to_c.recv(timeout_s=20.0)["event"] == "ckpt_done"
        ctx.gt.log_step(worker="C", op="attempt_ok")
        c_to_r.send({"event": "exit"})

        ctx.gt.log_expect_wait(
            victim="worker-C",
            blockers=["worker-R"],
            blocker_kind="conn",
            cause="wal_checkpoint_starvation",
            min_wait_ms=max(150, int(1000 * scale)),
            severity_expected="warning",
        )

        results = ctx.wait_all(timeout_s=30.0)
        for p in (r_to_c, c_to_r, c_to_w, w_to_c, c_to_ck, ck_to_c):
            p.close()
        for rc, out, err in results:
            if rc != 0:
                raise RuntimeError(f"s07 worker failed rc={rc}: {err}")
        return ctx.run_dir
