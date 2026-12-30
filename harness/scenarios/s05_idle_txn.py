"""S05: Idle / forgotten transaction.

Variant A (`idle_write`): A runs `BEGIN IMMEDIATE; INSERT ...` then sleeps ~1.1s
with NO active statements while B waits. GT: blocker=worker-A, cause=idle_transaction.

Variant B (`unfinalised_cursor`): In rollback DELETE mode, A runs `BEGIN; SELECT ...`
and fetches 1 row leaving the cursor open while sleeping ~1.1s; B tries to commit.
GT: blocker=worker-A, cause=idle_transaction.
"""

from __future__ import annotations

from pathlib import Path

from harness.common import EventPipe, RunContext
from harness.scenarios._helpers import init_db, spawn_inline_worker

IDLE_WRITE_HOLDER = r"""
import os, sys, time
from harness.common import EventPipe
from harness.scenarios._helpers import open_instrumented

db_path, hold_s, w_fd, r_fd = sys.argv[1], float(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
tx = EventPipe(r_fd=None, w_fd=w_fd)
rx = EventPipe(r_fd=r_fd, w_fd=None)

conn = open_instrumented(db_path, "worker-A", busy_timeout_ms=3000)
conn.execute("BEGIN IMMEDIATE")
conn.execute("INSERT INTO items(worker, val, pad) VALUES ('worker-A', 1, 'idle_write')").close()
tx.send({"event": "holding"})
time.sleep(hold_s)
conn.execute("COMMIT")
conn.close()
tx.send({"event": "committed"})
rx.recv(timeout_s=10.0)
"""

CURSOR_HOLDER = r"""
import os, sys, time
from harness.common import EventPipe
from harness.scenarios._helpers import open_instrumented

db_path, hold_s, w_fd, r_fd = sys.argv[1], float(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
tx = EventPipe(r_fd=None, w_fd=w_fd)
rx = EventPipe(r_fd=r_fd, w_fd=None)

conn = open_instrumented(db_path, "worker-A", busy_timeout_ms=3000)
conn.execute("BEGIN")
cur = conn.execute("SELECT id, worker, val FROM items")
row = cur.fetchone()  # leave cursor unfinalised!
assert row is not None
tx.send({"event": "holding"})
time.sleep(hold_s)
cur.close()
conn.execute("COMMIT")
conn.close()
tx.send({"event": "committed"})
rx.recv(timeout_s=10.0)
"""

VICTIM_CODE = r"""
import os, sys, time
from harness.common import EventPipe
from harness.scenarios._helpers import open_instrumented

db_path, busy_ms, r_fd, w_fd = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
rx = EventPipe(r_fd=r_fd, w_fd=None)
tx = EventPipe(r_fd=None, w_fd=w_fd)

conn = open_instrumented(db_path, "worker-B", busy_timeout_ms=busy_ms)
rx.recv(timeout_s=10.0)
t0 = time.monotonic_ns()
conn.execute("BEGIN IMMEDIATE")
conn.execute("INSERT INTO items(worker, val, pad) VALUES ('worker-B', 2, 'after_idle')")
conn.execute("COMMIT")
t1 = time.monotonic_ns()
conn.close()
tx.send({"event": "done", "wait_ms": (t1 - t0) / 1e6})
"""


def run(
    out_dir: Path,
    *,
    seed: int = 1,
    variant: str = "idle_write",
    scale: float = 1.0,
) -> Path:
    is_cursor = variant == "unfinalised_cursor"
    jmode = "DELETE" if is_cursor else "WAL"
    hold_s = max(0.25, 1.15 * scale)
    busy_ms = max(1200, int(2500 * scale))

    with RunContext(run_id=f"s05_{variant}_s{seed}", base_dir=out_dir, seed=seed) as ctx:
        setup = (
            [f"INSERT INTO items(worker, val, pad) VALUES ('seed', {i}, 'row')" for i in range(1, 20)]
            if is_cursor
            else None
        )
        init_db(ctx.db_path, journal_mode=jmode, setup_sql=setup)
        ctx.gt.log_run(
            scenario="s05_idle_txn",
            variant=variant,
            seed=seed,
            db_path=ctx.db_path,
            journal_mode=jmode,
            expected={"cause": "idle_transaction", "blocker": "worker-A"},
        )

        a_to_c, c_to_a = EventPipe(), EventPipe()
        c_to_b, b_to_c = EventPipe(), EventPipe()

        holder_code = CURSOR_HOLDER if is_cursor else IDLE_WRITE_HOLDER
        p_a = spawn_inline_worker(
            holder_code,
            [str(ctx.db_path), str(hold_s), str(a_to_c.w_fd), str(c_to_a.r_fd)],
            ctx.trace_dir,
            pass_fds=(a_to_c.w_fd, c_to_a.r_fd),
        )
        p_b = spawn_inline_worker(
            VICTIM_CODE,
            [str(ctx.db_path), str(busy_ms), str(c_to_b.r_fd), str(b_to_c.w_fd)],
            ctx.trace_dir,
            pass_fds=(c_to_b.r_fd, b_to_c.w_fd),
        )
        ctx._procs.extend([p_a, p_b])

        ctx.gt.log_worker(worker="A", pid=p_a.pid, role="holder", conn_label="worker-A")
        ctx.gt.log_worker(worker="B", pid=p_b.pid, role="victim", conn_label="worker-B")

        assert a_to_c.recv(timeout_s=15.0)["event"] == "holding"
        ctx.gt.log_step(worker="A", op="hold_start")
        c_to_b.send({"event": "go"})
        ctx.gt.log_step(worker="B", op="attempt_write", sql="BEGIN IMMEDIATE")

        assert a_to_c.recv(timeout_s=15.0)["event"] == "committed"
        ctx.gt.log_step(worker="A", op="commit")
        assert b_to_c.recv(timeout_s=15.0)["event"] == "done"
        c_to_a.send({"event": "exit"})

        ctx.gt.log_expect_wait(
            victim="worker-B",
            blockers=["worker-A"],
            blocker_kind="conn",
            cause="idle_transaction",
            min_wait_ms=max(100, int(500 * scale)),
            severity_expected="warning",
        )

        results = ctx.wait_all(timeout_s=30.0)
        for p in (a_to_c, c_to_a, c_to_b, b_to_c):
            p.close()
        for rc, out, err in results:
            if rc != 0:
                raise RuntimeError(f"s05 worker failed rc={rc}: {err}")
        return ctx.run_dir
