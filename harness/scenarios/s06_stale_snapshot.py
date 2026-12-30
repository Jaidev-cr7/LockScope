"""S06: Read-to-write upgrade with stale snapshot / deadlock avoidance.

Variant A (`wal`): B starts `BEGIN; SELECT` (WAL read snapshot), A commits an
INSERT, then B tries `INSERT` -> fails immediately with SQLITE_BUSY_SNAPSHOT (517).
GT: blocker_kind=invalidator, blockers=[worker-A], cause=stale_snapshot_upgrade.

Variant B (`rollback`): A and B both hold SHARED (`BEGIN; SELECT`); A upgrades
to RESERVED (`INSERT`), then B attempts `INSERT` -> immediate SQLITE_BUSY
(deadlock avoidance, no busy-handler wait).
GT: blocker_kind=conn, blockers=[worker-A], cause=stale_snapshot_upgrade.
"""

from __future__ import annotations

from pathlib import Path

from harness.common import EventPipe, RunContext
from harness.scenarios._helpers import init_db, spawn_inline_worker

WAL_VICTIM_B = r"""
import os, sqlite3, sys
from harness.common import EventPipe
from harness.scenarios._helpers import note_app_error, open_instrumented

db_path, w_fd, r_fd = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
tx = EventPipe(r_fd=None, w_fd=w_fd)
rx = EventPipe(r_fd=r_fd, w_fd=None)

conn = open_instrumented(db_path, "worker-B", busy_timeout_ms=2000)
conn.execute("BEGIN")
_ = conn.execute("SELECT count(*) FROM items").fetchone()
tx.send({"event": "snapshot_open"})

rx.recv(timeout_s=10.0)  # wait until A has committed
got_err = None
try:
    conn.execute("INSERT INTO items(worker, val, pad) VALUES ('worker-B', 2, 'stale')")
    conn.execute("COMMIT")
except sqlite3.OperationalError as exc:
    got_err = str(exc)
    rc = getattr(exc, "sqlite_errorcode", 517)
    note_app_error(conn, rc, got_err)
    conn.execute("ROLLBACK")

conn.close()
tx.send({"event": "done", "error": got_err})
"""

WAL_WRITER_A = r"""
import os, sys
from harness.common import EventPipe
from harness.scenarios._helpers import open_instrumented

db_path, r_fd, w_fd = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
rx = EventPipe(r_fd=r_fd, w_fd=None)
tx = EventPipe(r_fd=None, w_fd=w_fd)

conn = open_instrumented(db_path, "worker-A", busy_timeout_ms=2000)
rx.recv(timeout_s=10.0)
conn.execute("BEGIN IMMEDIATE")
conn.execute("INSERT INTO items(worker, val, pad) VALUES ('worker-A', 1, 'advance_wal')")
conn.execute("COMMIT")
conn.close()
tx.send({"event": "committed"})
"""

RB_HOLDER_A = r"""
import os, sys
from harness.common import EventPipe
from harness.scenarios._helpers import open_instrumented

db_path, w_fd, r_fd = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
tx = EventPipe(r_fd=None, w_fd=w_fd)
rx = EventPipe(r_fd=r_fd, w_fd=None)

conn = open_instrumented(db_path, "worker-A", busy_timeout_ms=2000)
conn.execute("BEGIN")
_ = conn.execute("SELECT count(*) FROM items").fetchone()
tx.send({"event": "shared_open"})
rx.recv(timeout_s=10.0)  # wait until B also holds SHARED
conn.execute("INSERT INTO items(worker, val, pad) VALUES ('worker-A', 1, 'reserved')")
tx.send({"event": "reserved_held"})
rx.recv(timeout_s=10.0)  # wait until B hits BUSY and rolls back
conn.execute("COMMIT")
conn.close()
tx.send({"event": "committed"})
"""

RB_VICTIM_B = r"""
import os, sqlite3, sys
from harness.common import EventPipe
from harness.scenarios._helpers import note_app_error, open_instrumented

db_path, w_fd, r_fd = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
tx = EventPipe(r_fd=None, w_fd=w_fd)
rx = EventPipe(r_fd=r_fd, w_fd=None)

conn = open_instrumented(db_path, "worker-B", busy_timeout_ms=2000)
conn.execute("BEGIN")
_ = conn.execute("SELECT count(*) FROM items").fetchone()
tx.send({"event": "shared_open"})
rx.recv(timeout_s=10.0)  # wait until A holds RESERVED
got_err = None
try:
    conn.execute("INSERT INTO items(worker, val, pad) VALUES ('worker-B', 2, 'upgrade_fail')")
    conn.execute("COMMIT")
except sqlite3.OperationalError as exc:
    got_err = str(exc)
    rc = getattr(exc, "sqlite_errorcode", 5)
    note_app_error(conn, rc, got_err)
    conn.execute("ROLLBACK")
conn.close()
tx.send({"event": "done", "error": got_err})
"""


def run(
    out_dir: Path,
    *,
    seed: int = 1,
    variant: str = "wal",
    scale: float = 1.0,
) -> Path:
    is_wal = variant.lower() == "wal"
    jmode = "WAL" if is_wal else "DELETE"

    with RunContext(run_id=f"s06_{variant}_s{seed}", base_dir=out_dir, seed=seed) as ctx:
        init_db(ctx.db_path, journal_mode=jmode)
        ctx.gt.log_run(
            scenario="s06_stale_snapshot",
            variant=variant,
            seed=seed,
            db_path=ctx.db_path,
            journal_mode=jmode,
            expected={"cause": "stale_snapshot_upgrade", "blocker": "worker-A"},
        )

        a_to_c, c_to_a = EventPipe(), EventPipe()
        b_to_c, c_to_b = EventPipe(), EventPipe()

        if is_wal:
            p_b = spawn_inline_worker(
                WAL_VICTIM_B,
                [str(ctx.db_path), str(b_to_c.w_fd), str(c_to_b.r_fd)],
                ctx.trace_dir,
                pass_fds=(b_to_c.w_fd, c_to_b.r_fd),
            )
            p_a = spawn_inline_worker(
                WAL_WRITER_A,
                [str(ctx.db_path), str(c_to_a.r_fd), str(a_to_c.w_fd)],
                ctx.trace_dir,
                pass_fds=(c_to_a.r_fd, a_to_c.w_fd),
            )
            ctx._procs.extend([p_b, p_a])
            ctx.gt.log_worker(worker="A", pid=p_a.pid, role="holder", conn_label="worker-A")
            ctx.gt.log_worker(worker="B", pid=p_b.pid, role="victim", conn_label="worker-B")

            assert b_to_c.recv(timeout_s=15.0)["event"] == "snapshot_open"
            ctx.gt.log_step(worker="B", op="snapshot_open", sql="SELECT count(*) FROM items")
            c_to_a.send({"event": "go"})
            assert a_to_c.recv(timeout_s=15.0)["event"] == "committed"
            ctx.gt.log_step(worker="A", op="commit", sql="INSERT INTO items")
            c_to_b.send({"event": "go"})
            res_b = b_to_c.recv(timeout_s=15.0)
            assert res_b["error"] is not None, "Expected SQLITE_BUSY_SNAPSHOT in WAL mode"
            ctx.gt.log_step(worker="B", op="attempt_busy", sql="INSERT INTO items")

            ctx.gt.log_expect_wait(
                victim="worker-B",
                blockers=["worker-A"],
                blocker_kind="invalidator",
                cause="stale_snapshot_upgrade",
                min_wait_ms=0,
                severity_expected="warning",
            )
        else:
            p_a = spawn_inline_worker(
                RB_HOLDER_A,
                [str(ctx.db_path), str(a_to_c.w_fd), str(c_to_a.r_fd)],
                ctx.trace_dir,
                pass_fds=(a_to_c.w_fd, c_to_a.r_fd),
            )
            p_b = spawn_inline_worker(
                RB_VICTIM_B,
                [str(ctx.db_path), str(b_to_c.w_fd), str(c_to_b.r_fd)],
                ctx.trace_dir,
                pass_fds=(b_to_c.w_fd, c_to_b.r_fd),
            )
            ctx._procs.extend([p_a, p_b])
            ctx.gt.log_worker(worker="A", pid=p_a.pid, role="holder", conn_label="worker-A")
            ctx.gt.log_worker(worker="B", pid=p_b.pid, role="victim", conn_label="worker-B")

            assert a_to_c.recv(timeout_s=15.0)["event"] == "shared_open"
            assert b_to_c.recv(timeout_s=15.0)["event"] == "shared_open"
            c_to_a.send({"event": "upgrade"})
            assert a_to_c.recv(timeout_s=15.0)["event"] == "reserved_held"
            c_to_b.send({"event": "upgrade"})
            res_b = b_to_c.recv(timeout_s=15.0)
            assert res_b["error"] is not None, "Expected immediate SQLITE_BUSY in rollback upgrade"
            ctx.gt.log_step(worker="B", op="attempt_busy", sql="INSERT INTO items")
            c_to_a.send({"event": "commit"})
            assert a_to_c.recv(timeout_s=15.0)["event"] == "committed"

            ctx.gt.log_expect_wait(
                victim="worker-B",
                blockers=["worker-A"],
                blocker_kind="conn",
                cause="stale_snapshot_upgrade",
                min_wait_ms=0,
                severity_expected="warning",
            )

        results = ctx.wait_all(timeout_s=30.0)
        for p in (a_to_c, c_to_a, b_to_c, c_to_b):
            p.close()
        for rc, out, err in results:
            if rc != 0:
                raise RuntimeError(f"s06 worker failed rc={rc}: {err}")
        return ctx.run_dir
