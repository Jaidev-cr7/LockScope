"""Cross-platform crash-recovery E2E test (Linux, macOS, Windows).

Spawns a child Python process with LockScope file-backed ring enabled
(LOCKSCOPE_RING_FILE=1, LOCKSCOPE_FLUSH_MS=5000, LOCKSCOPE_DEFAULT_VFS=1),
executes 20 WAL commits, and hard-kills it (SIGKILL on POSIX, TerminateProcess
on Windows). Verifies:
  1. `proc-*.ring` survives the hard kill.
  2. `recover_run_dir()` salvages unflushed events into `proc-*.recovered.jsonl`.
  3. `ingest_traces()` ingests the run cleanly with `ended == "recovered"`.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
ANALYZER_DIR = ROOT / "analyzer"
PY_INT_DIR = ROOT / "integrations" / "python"

for _p in (str(ANALYZER_DIR), str(PY_INT_DIR), str(ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from lockscope.ingest import ingest_traces
from lockscope.recover import recover_run_dir
from lockscope_py.driver import find_library

try:
    LIB_PATH: Path | None = find_library()
except FileNotFoundError:
    LIB_PATH = None


_CHILD_SCRIPT = r"""
import os
import sqlite3
import sys
import time
import lockscope_py

db_path = sys.argv[1]
trace_root = sys.argv[2]
run_id = sys.argv[3]

lockscope_py.install(trace_dir=trace_root, run_id=run_id, make_default=True)
conn = lockscope_py.connect(db_path, tag="crash-worker", isolation_level=None)
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("CREATE TABLE IF NOT EXISTS crash_items (id INTEGER PRIMARY KEY, val TEXT)")

for i in range(1, 21):
    conn.execute("BEGIN IMMEDIATE")
    conn.execute("INSERT INTO crash_items VALUES (?, ?)", (i, f"row-{i}"))
    conn.execute("COMMIT")

# Signal parent that all 20 WAL commits have completed, then sleep without
# calling flush() or shutdown() so the parent can hard-kill us before the
# 5000 ms flush timer fires.
print("COMMITS_DONE", flush=True)
time.sleep(60.0)
"""


@unittest.skipUnless(
    LIB_PATH is not None and LIB_PATH.exists(),
    "LockScope native library not built; run `make ext` or CMake build",
)
class TestCrashRecoveryE2E(unittest.TestCase):
    def test_hard_kill_ring_recovery_and_ingest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            trace_root = tdir / "traces"
            db_path = tdir / "crash_wal.db"
            run_id = "crash-e2e"

            env = dict(os.environ)
            pp_parts = [str(ANALYZER_DIR), str(PY_INT_DIR), str(ROOT)]
            if env.get("PYTHONPATH"):
                pp_parts.append(env["PYTHONPATH"])
            env["PYTHONPATH"] = os.pathsep.join(pp_parts)
            env["LOCKSCOPE_LIB"] = str(LIB_PATH)
            env["LOCKSCOPE_MODE"] = "record"
            env["LOCKSCOPE_DIR"] = str(trace_root)
            env["LOCKSCOPE_RUN_ID"] = run_id
            env["LOCKSCOPE_RING_FILE"] = "1"
            env["LOCKSCOPE_FLUSH_MS"] = "5000"
            env["LOCKSCOPE_DEFAULT_VFS"] = "1"

            proc = subprocess.Popen(
                [sys.executable, "-c", _CHILD_SCRIPT, str(db_path), str(trace_root), run_id],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            try:
                assert proc.stdout is not None
                ready_line = ""
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    if line.strip() == "COMMITS_DONE":
                        ready_line = line.strip()
                        break

                if ready_line != "COMMITS_DONE":
                    stderr_out = proc.stderr.read() if proc.stderr else ""
                    self.fail(
                        f"Child process exited before COMMITS_DONE (rc={proc.poll()}): stderr={stderr_out}"
                    )

                # Hard-kill child: SIGKILL on POSIX, TerminateProcess on Windows.
                proc.kill()
                proc.wait(timeout=10)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=10)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

            self.assertNotEqual(proc.returncode, 0, "Expected non-zero exit code after hard kill")

            run_dir = trace_root / run_id
            self.assertTrue(run_dir.is_dir(), f"Expected trace run dir to exist: {run_dir}")

            # 1. Verify proc-*.ring survived the hard kill.
            ring_files = sorted(run_dir.glob("proc-*.ring"))
            self.assertGreaterEqual(
                len(ring_files),
                1,
                f"Expected surviving proc-*.ring in {run_dir}; found {[p.name for p in run_dir.iterdir()]}",
            )

            # 2. Recover unflushed events from ring files into proc-*.recovered.jsonl.
            results = recover_run_dir(run_dir)
            self.assertGreaterEqual(len(results), 1, "Expected recover_run_dir() to process >= 1 ring file")

            total_salvaged = sum(count for _, count in results)
            self.assertGreater(
                total_salvaged,
                0,
                f"Expected unflushed events to be salvaged from ring; results={results}",
            )

            recovered_files = sorted(run_dir.glob("proc-*.recovered.jsonl"))
            self.assertGreaterEqual(len(recovered_files), 1, "Expected proc-*.recovered.jsonl output")
            for rfile in recovered_files:
                self.assertGreater(rfile.stat().st_size, 0, f"Recovered JSONL is empty: {rfile}")

            # 3. Verify ingest_traces() ingests the salvaged trace cleanly with ended='recovered'.
            bundle = ingest_traces(run_dir)
            self.assertGreaterEqual(len(bundle.processes), 1, "Expected >= 1 process in ingested bundle")

            ended_states = {pid: pinfo.ended for pid, pinfo in bundle.processes.items()}
            self.assertIn(
                "recovered",
                ended_states.values(),
                f"Expected at least one process with ended='recovered', got {ended_states}",
            )

            all_evs = [ev for stream in bundle.proc_streams.values() for ev in stream]
            self.assertTrue(
                any(ev.raw.get("recovered") for ev in all_evs),
                "Expected recovered events flagged in ingested stream",
            )
            self.assertTrue(
                any(ev.t in ("lock", "shm_lock", "stmt_start") for ev in all_evs),
                "Expected SQLite lock/stmt events salvaged from the 20 WAL commits",
            )


if __name__ == "__main__":
    unittest.main()
