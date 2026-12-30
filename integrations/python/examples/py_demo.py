"""Two-thread same-process SQLite contention demo using LockScope Python driver (T4-PY)."""

from __future__ import annotations

import argparse
from pathlib import Path
import tempfile
import threading
import time

from lockscope.classify import AnalysisReport, analyze_run
from lockscope.report import format_analyze_text
import lockscope_py


def run_demo(
    work_dir: Path | str,
    *,
    run_id: str = "py-demo",
    hold_s: float = 1.15,
) -> AnalysisReport:
    """Run a two-thread rollback-mode write contention demo and return AnalysisReport."""
    wdir = Path(work_dir).resolve()
    wdir.mkdir(parents=True, exist_ok=True)
    trace_root = wdir / "traces"
    db_path = wdir / "demo.db"

    lockscope_py.install(trace_dir=trace_root, run_id=run_id)

    # Initialize schema in rollback (DELETE) journal mode
    init_conn = lockscope_py.connect(db_path, tag="setup", isolation_level=None)
    try:
        init_conn.execute("PRAGMA journal_mode=DELETE")
        init_conn.execute("CREATE TABLE IF NOT EXISTS demo_items (id INTEGER PRIMARY KEY, val TEXT)")
    finally:
        init_conn.close()

    holder_ready = threading.Event()
    errors: list[BaseException] = []

    def holder_worker() -> None:
        conn = lockscope_py.connect(db_path, tag="holder-writer", timeout=5.0, isolation_level=None)
        try:
            def slow_work(sec: float) -> str:
                holder_ready.set()
                time.sleep(sec)
                return "held"

            conn.create_function("slow_work", 1, slow_work)
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT INTO demo_items VALUES (1, slow_work(?))", (hold_s,))
            conn.execute("COMMIT")
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)
            holder_ready.set()
        finally:
            conn.close()

    def victim_worker() -> None:
        holder_ready.wait(timeout=5.0)
        time.sleep(0.05)
        conn = lockscope_py.connect(db_path, tag="victim-writer", timeout=5.0, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT INTO demo_items VALUES (2, 'victim')")
            conn.execute("COMMIT")
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)
        finally:
            conn.close()

    t1 = threading.Thread(target=holder_worker, name="holder-writer")
    t2 = threading.Thread(target=victim_worker, name="victim-writer")
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    if errors:
        raise errors[0]

    lockscope_py.flush()
    run_dir = trace_root / run_id
    return analyze_run(run_dir)


def main() -> int:
    parser = argparse.ArgumentParser(description="LockScope 2-thread Python contention demo")
    parser.add_argument("--dir", default=None, help="Working directory (default: temp dir)")
    parser.add_argument("--hold-s", type=float, default=1.15, help="Holder write duration in seconds")
    args = parser.parse_args()

    if args.dir:
        rep = run_demo(args.dir, hold_s=args.hold_s)
        print(format_analyze_text(rep))
    else:
        with tempfile.TemporaryDirectory() as td:
            rep = run_demo(td, hold_s=args.hold_s)
            print(format_analyze_text(rep))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
