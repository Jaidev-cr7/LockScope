"""Multiprocessing (spawn & fork) SQLite contention demo using LockScope (T4-PY)."""

from __future__ import annotations

import argparse
import multiprocessing as mp
from pathlib import Path
import sys
import tempfile
import time

from lockscope.classify import AnalysisReport, analyze_run
from lockscope.report import format_analyze_text
import lockscope_py


def _mp_holder(db_path: str, trace_root: str, run_id: str, hold_s: float, ready_ev: mp.Event) -> None:
    if not lockscope_py.is_installed():
        lockscope_py.install(trace_dir=trace_root, run_id=run_id)
    conn = lockscope_py.connect(db_path, tag="mp-holder", timeout=5.0, isolation_level=None)
    try:
        def slow_work(sec: float) -> str:
            ready_ev.set()
            time.sleep(sec)
            return "mp-held"

        conn.create_function("slow_work", 1, slow_work)
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT INTO mp_items VALUES (1, slow_work(?))", (hold_s,))
        conn.execute("COMMIT")
    finally:
        conn.close()
        lockscope_py.flush()
        lockscope_py.shutdown()


def _mp_victim(db_path: str, trace_root: str, run_id: str, ready_ev: mp.Event) -> None:
    if not lockscope_py.is_installed():
        lockscope_py.install(trace_dir=trace_root, run_id=run_id)
    ready_ev.wait(timeout=5.0)
    time.sleep(0.05)
    conn = lockscope_py.connect(db_path, tag="mp-victim", timeout=5.0, isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT INTO mp_items VALUES (2, 'mp-victim')")
        conn.execute("COMMIT")
    finally:
        conn.close()
        lockscope_py.flush()
        lockscope_py.shutdown()


def run_mp_demo(
    work_dir: Path | str,
    *,
    start_method: str = "spawn",
    run_id: str = "mp-demo",
    hold_s: float = 1.15,
) -> AnalysisReport:
    """Run a two-process contention demo using `spawn` or `fork` and return AnalysisReport."""
    wdir = Path(work_dir).resolve()
    wdir.mkdir(parents=True, exist_ok=True)
    trace_root = wdir / "traces"
    db_path = wdir / "mp_demo.db"

    # Initialize DB in a plain sqlite3 connection (not holding open handles across fork)
    import sqlite3

    setup = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        setup.execute("PRAGMA journal_mode=DELETE")
        setup.execute("CREATE TABLE IF NOT EXISTS mp_items (id INTEGER PRIMARY KEY, val TEXT)")
    finally:
        setup.close()

    if start_method == "fork":
        if sys.platform == "win32":
            raise RuntimeError("fork start method is not supported on Windows; use 'spawn'")
        # Install in parent BEFORE fork to exercise pthread_atfork child reset!
        lockscope_py.install(trace_dir=trace_root, run_id=run_id)

    ctx = mp.get_context(start_method)
    ready_ev = ctx.Event()

    p1 = ctx.Process(
        target=_mp_holder,
        args=(str(db_path), str(trace_root), run_id, hold_s, ready_ev),
    )
    p2 = ctx.Process(
        target=_mp_victim,
        args=(str(db_path), str(trace_root), run_id, ready_ev),
    )
    p1.start()
    p2.start()
    p1.join(timeout=15.0)
    p2.join(timeout=15.0)

    if p1.exitcode != 0 or p2.exitcode != 0:
        raise RuntimeError(f"worker failed: p1={p1.exitcode}, p2={p2.exitcode}")

    if start_method == "fork":
        lockscope_py.flush()

    run_dir = trace_root / run_id
    return analyze_run(run_dir)


def main() -> int:
    parser = argparse.ArgumentParser(description="LockScope multiprocessing contention demo")
    choices = ["spawn"] if sys.platform == "win32" else ["spawn", "fork"]
    parser.add_argument("--start-method", choices=choices, default="spawn")
    parser.add_argument("--dir", default=None)
    parser.add_argument("--hold-s", type=float, default=1.15)
    args = parser.parse_args()

    if args.dir:
        rep = run_mp_demo(args.dir, start_method=args.start_method, hold_s=args.hold_s)
        print(format_analyze_text(rep))
    else:
        with tempfile.TemporaryDirectory() as td:
            rep = run_mp_demo(td, start_method=args.start_method, hold_s=args.hold_s)
            print(format_analyze_text(rep))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
