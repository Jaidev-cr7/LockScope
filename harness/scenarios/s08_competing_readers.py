"""S08: Multiple competing readers (rollback + WAL).

Rollback (`rollback`):
  - 4 readers (`reader-1..4`) hold `BEGIN; SELECT` (~0.9s).
  - Writer (`writer-W`) runs `BEGIN IMMEDIATE; INSERT; COMMIT` (enters PENDING,
    blocked by all 4 SHARED readers).
  - 5th reader (`reader-5`) attempts `BEGIN; SELECT` while writer holds PENDING
    and is blocked by `writer-W`.
  - GT: writer-W blocked by all 4 readers (`reader-1..4`).

WAL (`wal`):
  - 4 readers hold `BEGIN; SELECT` + 1 writer runs `BEGIN IMMEDIATE; INSERT; COMMIT`.
  - Writer is NOT blocked by readers (`gt_expect_none`).
"""

from __future__ import annotations

import time
from pathlib import Path

from harness.common import EventPipe, RunContext
from harness.scenarios._helpers import init_db, spawn_inline_worker

READER_CODE = r"""
import os, sys, time
from harness.common import EventPipe
from harness.scenarios._helpers import open_instrumented

db_path, tag, hold_s, w_fd, r_fd = (
    sys.argv[1], sys.argv[2], float(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
)
tx = EventPipe(r_fd=None, w_fd=w_fd)
rx = EventPipe(r_fd=r_fd, w_fd=None)

conn = open_instrumented(db_path, tag, busy_timeout_ms=3000)
conn.execute("BEGIN")
_ = conn.execute("SELECT count(*) FROM items").fetchone()
tx.send({"event": "reading", "tag": tag})
rx.recv(timeout_s=10.0)  # release signal after hold
time.sleep(hold_s)
conn.execute("COMMIT")
conn.close()
tx.send({"event": "done", "tag": tag})
"""

WRITER_CODE = r"""
import os, sys, time
from harness.common import EventPipe
from harness.scenarios._helpers import open_instrumented

db_path, busy_ms, r_fd, w_fd = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
rx = EventPipe(r_fd=r_fd, w_fd=None)
tx = EventPipe(r_fd=None, w_fd=w_fd)

conn = open_instrumented(db_path, "writer-W", busy_timeout_ms=busy_ms)
rx.recv(timeout_s=10.0)
t0 = time.monotonic_ns()
conn.execute("BEGIN IMMEDIATE")
conn.execute("INSERT INTO items(worker, val, pad) VALUES ('writer-W', 1, 'competing')")
tx.send({"event": "committing"})
conn.execute("COMMIT")
t1 = time.monotonic_ns()
conn.close()
tx.send({"event": "done", "wait_ms": (t1 - t0) / 1e6})
"""

LATE_READER_CODE = r"""
import os, sys, time
from harness.common import EventPipe
from harness.scenarios._helpers import open_instrumented

db_path, busy_ms, r_fd, w_fd = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
rx = EventPipe(r_fd=r_fd, w_fd=None)
tx = EventPipe(r_fd=None, w_fd=w_fd)

conn = open_instrumented(db_path, "reader-5", busy_timeout_ms=busy_ms)
rx.recv(timeout_s=10.0)
t0 = time.monotonic_ns()
conn.execute("BEGIN")
_ = conn.execute("SELECT count(*) FROM items").fetchone()
conn.execute("COMMIT")
t1 = time.monotonic_ns()
conn.close()
tx.send({"event": "done", "wait_ms": (t1 - t0) / 1e6})
"""


def run(
    out_dir: Path,
    *,
    seed: int = 1,
    variant: str = "rollback",
    scale: float = 1.0,
) -> Path:
    is_wal = variant.lower() == "wal"
    jmode = "WAL" if is_wal else "DELETE"
    hold_s = max(0.25, 0.9 * scale)
    busy_ms = max(1500, int(3000 * scale))

    with RunContext(run_id=f"s08_{variant}_s{seed}", base_dir=out_dir, seed=seed) as ctx:
        init_db(ctx.db_path, journal_mode=jmode)
        ctx.gt.log_run(
            scenario="s08_competing_readers",
            variant=variant,
            seed=seed,
            db_path=ctx.db_path,
            journal_mode=jmode,
            expected=(
                {"healthy": True}
                if is_wal
                else {"blockers": [f"reader-{i}" for i in range(1, 5)]}
            ),
        )

        reader_pipes: list[tuple[EventPipe, EventPipe]] = []
        reader_tags = [f"reader-{i}" for i in range(1, 5)]
        for tag in reader_tags:
            r_to_c, c_to_r = EventPipe(), EventPipe()
            reader_pipes.append((r_to_c, c_to_r))
            p = spawn_inline_worker(
                READER_CODE,
                [str(ctx.db_path), tag, str(hold_s), str(r_to_c.w_fd), str(c_to_r.r_fd)],
                ctx.trace_dir,
                pass_fds=(r_to_c.w_fd, c_to_r.r_fd),
            )
            ctx._procs.append(p)
            ctx.gt.log_worker(worker=tag, pid=p.pid, role="reader", conn_label=tag)

        c_to_w, w_to_c = EventPipe(), EventPipe()
        p_w = spawn_inline_worker(
            WRITER_CODE,
            [str(ctx.db_path), str(busy_ms), str(c_to_w.r_fd), str(w_to_c.w_fd)],
            ctx.trace_dir,
            pass_fds=(c_to_w.r_fd, w_to_c.w_fd),
        )
        ctx._procs.append(p_w)
        ctx.gt.log_worker(worker="W", pid=p_w.pid, role="victim", conn_label="writer-W")

        c_to_r5: EventPipe | None = None
        r5_to_c: EventPipe | None = None
        if not is_wal:
            c_to_r5, r5_to_c = EventPipe(), EventPipe()
            p_r5 = spawn_inline_worker(
                LATE_READER_CODE,
                [str(ctx.db_path), str(busy_ms), str(c_to_r5.r_fd), str(r5_to_c.w_fd)],
                ctx.trace_dir,
                pass_fds=(c_to_r5.r_fd, r5_to_c.w_fd),
            )
            ctx._procs.append(p_r5)
            ctx.gt.log_worker(worker="reader-5", pid=p_r5.pid, role="victim", conn_label="reader-5")

        for r_to_c, _ in reader_pipes:
            assert r_to_c.recv(timeout_s=15.0)["event"] == "reading"

        c_to_w.send({"event": "go"})
        assert w_to_c.recv(timeout_s=15.0)["event"] == "committing"

        if not is_wal:
            assert c_to_r5 is not None and r5_to_c is not None
            time.sleep(0.08)  # let writer enter PENDING on COMMIT
            c_to_r5.send({"event": "go"})

        # Start readers' hold countdown
        for _, c_to_r in reader_pipes:
            c_to_r.send({"event": "countdown"})

        for r_to_c, _ in reader_pipes:
            assert r_to_c.recv(timeout_s=15.0)["event"] == "done"
        assert w_to_c.recv(timeout_s=15.0)["event"] == "done"
        if r5_to_c is not None:
            assert r5_to_c.recv(timeout_s=15.0)["event"] == "done"

        if is_wal:
            ctx.gt.log_expect_none(reason="WAL readers do not block writer")
        else:
            ctx.gt.log_expect_wait(
                victim="writer-W",
                blockers=reader_tags,
                blocker_kind="conn",
                cause="idle_transaction",
                min_wait_ms=max(100, int(400 * scale)),
                severity_expected="warning",
            )
            ctx.gt.log_expect_wait(
                victim="reader-5",
                blockers=["writer-W"],
                blocker_kind="conn",
                cause="long_write_transaction",
                min_wait_ms=max(100, int(400 * scale)),
                severity_expected="warning",
            )

        results = ctx.wait_all(timeout_s=30.0)
        for p1, p2 in reader_pipes:
            p1.close()
            p2.close()
        c_to_w.close()
        w_to_c.close()
        if c_to_r5 is not None:
            c_to_r5.close()
        if r5_to_c is not None:
            r5_to_c.close()
        for rc, out, err in results:
            if rc != 0:
                raise RuntimeError(f"s08 worker failed rc={rc}: {err}")
        return ctx.run_dir
