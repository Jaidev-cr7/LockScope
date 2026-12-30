"""S09: External / uninstrumented lock holder.

Spawns an UNINSTRUMENTED Python subprocess (never loads liblockscope.so) holding
a write lock for ~1.0s while `LockSampler` polls `/proc/locks` at 25ms into
`os-sampler.jsonl`, and an instrumented victim waits with busy_timeout=2500ms.
GT: blocker_kind=external_proc, blockers=[pid:<ext_pid>], cause=external_holder.
"""

from __future__ import annotations

import threading
from pathlib import Path

from lockscope.sampler import LockSampler

from harness.common import EventPipe, RunContext
from harness.scenarios._helpers import init_db, spawn_inline_worker

EXT_HOLDER_CODE = r"""
import os, sqlite3, sys, time
from harness.common import EventPipe

db_path, hold_s, w_fd, r_fd = sys.argv[1], float(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
tx = EventPipe(r_fd=None, w_fd=w_fd)
rx = EventPipe(r_fd=r_fd, w_fd=None)

# Deliberately UNINSTRUMENTED: standard sqlite3, no liblockscope.so loaded
conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
conn.execute("BEGIN IMMEDIATE")
conn.execute("INSERT INTO items(worker, val, pad) VALUES ('external', 1, 'uninstrumented')")
tx.send({"event": "holding", "pid": os.getpid()})
time.sleep(hold_s)
conn.execute("COMMIT")
conn.close()
tx.send({"event": "committed", "pid": os.getpid()})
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
conn.execute("INSERT INTO items(worker, val, pad) VALUES ('worker-B', 2, 'after_ext')")
conn.execute("COMMIT")
t1 = time.monotonic_ns()
conn.close()
tx.send({"event": "done", "wait_ms": (t1 - t0) / 1e6})
"""


def run(
    out_dir: Path,
    *,
    seed: int = 1,
    variant: str = "wal",
    scale: float = 1.0,
) -> Path:
    jmode = "WAL" if variant.lower() == "wal" else "DELETE"
    hold_s = max(0.3, 1.05 * scale)
    busy_ms = max(1200, int(2500 * scale))

    with RunContext(run_id=f"s09_{variant}_s{seed}", base_dir=out_dir, seed=seed) as ctx:
        init_db(ctx.db_path, journal_mode=jmode)
        ctx.gt.log_run(
            scenario="s09_external_holder",
            variant=variant,
            seed=seed,
            db_path=ctx.db_path,
            journal_mode=jmode,
            expected={"cause": "external_holder", "blocker_kind": "external_proc"},
        )

        # Start LockSampler polling /proc/locks at 25ms into trace_dir/os-sampler.jsonl
        stop_sampler = threading.Event()
        sampler = LockSampler(ctx.db_path)
        sampler_out = ctx.trace_dir / "os-sampler.jsonl"
        sampler_thread = threading.Thread(
            target=sampler.poll_loop,
            args=(sampler_out,),
            kwargs={"interval_ms": 25.0, "stop_event": stop_sampler},
            daemon=True,
        )
        sampler_thread.start()

        a_to_c, c_to_a = EventPipe(), EventPipe()
        c_to_b, b_to_c = EventPipe(), EventPipe()

        p_ext = spawn_inline_worker(
            EXT_HOLDER_CODE,
            [str(ctx.db_path), str(hold_s), str(a_to_c.w_fd), str(c_to_a.r_fd)],
            ctx.trace_dir,
            instrumented=False,
            pass_fds=(a_to_c.w_fd, c_to_a.r_fd),
        )
        p_vic = spawn_inline_worker(
            VICTIM_CODE,
            [str(ctx.db_path), str(busy_ms), str(c_to_b.r_fd), str(b_to_c.w_fd)],
            ctx.trace_dir,
            instrumented=True,
            pass_fds=(c_to_b.r_fd, b_to_c.w_fd),
        )
        ctx._procs.extend([p_ext, p_vic])

        ext_label = f"pid:{p_ext.pid}"
        ctx.gt.log_worker(worker="EXT", pid=p_ext.pid, role="external", conn_label=ext_label)
        ctx.gt.log_worker(worker="B", pid=p_vic.pid, role="victim", conn_label="worker-B")

        assert a_to_c.recv(timeout_s=15.0)["event"] == "holding"
        ctx.gt.log_step(worker="EXT", op="hold_start")

        c_to_b.send({"event": "go"})
        ctx.gt.log_step(worker="B", op="attempt_write", sql="BEGIN IMMEDIATE")

        assert a_to_c.recv(timeout_s=15.0)["event"] == "committed"
        ctx.gt.log_step(worker="EXT", op="commit")
        assert b_to_c.recv(timeout_s=15.0)["event"] == "done"
        c_to_a.send({"event": "exit"})

        ctx.gt.log_expect_wait(
            victim="worker-B",
            blockers=[ext_label],
            blocker_kind="external_proc",
            cause="external_holder",
            min_wait_ms=max(100, int(400 * scale)),
            severity_expected="warning",
        )

        results = ctx.wait_all(timeout_s=30.0)
        stop_sampler.set()
        sampler_thread.join(timeout=5.0)
        for p in (a_to_c, c_to_a, c_to_b, b_to_c):
            p.close()
        for rc, out, err in results:
            if rc != 0:
                raise RuntimeError(f"s09 worker failed rc={rc}: {err}")
        return ctx.run_dir
