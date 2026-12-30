"""End-to-end Python integration tests against host sqlite3 + LockScope native library (T4-PY)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import warnings

ROOT = Path(__file__).resolve().parents[2]
PY_INT_DIR = ROOT / "integrations" / "python"
EXAMPLES_DIR = PY_INT_DIR / "examples"

if str(PY_INT_DIR) not in sys.path:
    sys.path.insert(0, str(PY_INT_DIR))

from lockscope.classify import analyze_run
from lockscope.ingest import ingest_traces
from lockscope_py.driver import _build_vfs_uri, find_library

try:
    LIB_PATH: Path | None = find_library()
except FileNotFoundError:
    LIB_PATH = None


def _run_py_snippet(code: str, *, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


def _base_env(trace_dir: Path, run_id: str) -> dict[str, str]:
    env = dict(os.environ)
    pp_parts = [str(ROOT / "analyzer"), str(PY_INT_DIR), str(ROOT)]
    if env.get("PYTHONPATH"):
        pp_parts.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(pp_parts)
    env["LOCKSCOPE_LIB"] = str(LIB_PATH)
    env["LOCKSCOPE_DIR"] = str(trace_dir)
    env["LOCKSCOPE_RUN_ID"] = run_id
    env["LOCKSCOPE_MODE"] = "record"
    return env


@unittest.skipUnless(
    LIB_PATH is not None and LIB_PATH.exists(),
    "LockScope native library not built; run `make ext` or CMake build",
)
class TestPythonIntegration(unittest.TestCase):
    def test_vfs_uri_builder(self) -> None:
        """Verify _build_vfs_uri produces RFC 8089 file:/// URIs and preserves existing file: URIs."""
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sub dir" / "test.db"
            uri = _build_vfs_uri(db, "lockscope")
            self.assertTrue(uri.startswith("file:///"), f"unexpected uri: {uri}")
            self.assertTrue(uri.endswith("?vfs=lockscope"), f"unexpected uri: {uri}")
            self.assertIn("sub%20dir", uri)

            existing = _build_vfs_uri("file:///tmp/a.db?mode=ro", "lockscope")
            self.assertEqual(existing, "file:///tmp/a.db?mode=ro&vfs=lockscope")
    def test_install_connect_ctx_e_and_app_error_busy(self) -> None:
        """Verify install(), connect(), conn_id, tag, ctx_level=E, app_error on BUSY, and trace callback warning."""
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            trace_root = tdir / "traces"
            db_path = tdir / "basic.db"
            run_id = "py-basic"

            snippet = f"""
import sqlite3, warnings
import lockscope_py

info = lockscope_py.install(trace_dir={str(trace_root)!r}, run_id={run_id!r})
assert info["sqlite_version"] == sqlite3.sqlite_version

c1 = lockscope_py.connect({str(db_path)!r}, tag="alpha", timeout=0.05, isolation_level=None)
c2 = lockscope_py.connect({str(db_path)!r}, tag="beta", timeout=0.05, isolation_level=None)
assert c1.conn_id >= 1
assert c2.conn_id > c1.conn_id
c1.note("hello-note")

with warnings.catch_warnings(record=True) as w:
    warnings.simplefilter("always")
    c2.set_trace_callback(lambda s: None)
    assert any(issubclass(x.category, UserWarning) for x in w), "expected set_trace_callback UserWarning"
    c2.set_trace_callback(None)

c1.execute("PRAGMA journal_mode=DELETE")
c1.execute("CREATE TABLE t (x INTEGER)")
c1.execute("BEGIN IMMEDIATE")
c1.execute("INSERT INTO t VALUES (1)")

got_busy = False
try:
    c2.execute("BEGIN IMMEDIATE")
except sqlite3.OperationalError:
    got_busy = True
assert got_busy, "expected SQLITE_BUSY OperationalError"

c1.execute("COMMIT")
c1.close()
c2.close()
lockscope_py.flush()
lockscope_py.shutdown()
"""
            proc = _run_py_snippet(snippet, env=_base_env(trace_root, run_id))
            self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")

            run_dir = trace_root / run_id
            bundle = ingest_traces(run_dir)
            self.assertEqual(len(bundle.processes), 1)
            tags = set(bundle.conn_tags.values())
            self.assertIn("alpha", tags)
            self.assertIn("beta", tags)

            all_evs = [ev for stream in bundle.proc_streams.values() for ev in stream]
            lock_evs = [ev for ev in all_evs if ev.t == "lock"]
            self.assertTrue(any(ev.raw.get("ctx") == "E" for ev in lock_evs), "expected ctx_level=E lock events")

            app_errs = [ev for ev in all_evs if ev.t == "app_error"]
            self.assertGreaterEqual(len(app_errs), 1, "expected app_error event on SQLITE_BUSY")
            self.assertEqual(app_errs[0].raw.get("rc"), 5)

    def test_wal_busy_snapshot_app_error_517(self) -> None:
        """Verify WAL stale-snapshot upgrade records app_error with rcx=517 (SQLITE_BUSY_SNAPSHOT)."""
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            trace_root = tdir / "traces"
            db_path = tdir / "wal_snap.db"
            run_id = "py-wal-snap"

            snippet = f"""
import sqlite3
import lockscope_py

lockscope_py.install(trace_dir={str(trace_root)!r}, run_id={run_id!r})
c1 = lockscope_py.connect({str(db_path)!r}, tag="reader-upgrader", timeout=0.05, isolation_level=None)
c2 = lockscope_py.connect({str(db_path)!r}, tag="concurrent-writer", timeout=0.05, isolation_level=None)

c1.execute("PRAGMA journal_mode=WAL")
c1.execute("CREATE TABLE t (x INTEGER)")
c1.execute("INSERT INTO t VALUES (0)")

# c1 starts a deferred read transaction (acquires READ slot)
c1.execute("BEGIN DEFERRED")
c1.execute("SELECT count(*) FROM t").fetchall()

# c2 commits a write while c1 holds its read snapshot
c2.execute("BEGIN IMMEDIATE")
c2.execute("INSERT INTO t VALUES (1)")
c2.execute("COMMIT")

# c1 attempts to upgrade to write -> SQLITE_BUSY_SNAPSHOT (517)
got_snap = False
try:
    c1.execute("INSERT INTO t VALUES (2)")
except sqlite3.OperationalError as exc:
    got_snap = (getattr(exc, "sqlite_errorcode", 0) == 517)
assert got_snap, "expected SQLITE_BUSY_SNAPSHOT (517)"

c1.execute("ROLLBACK")
c1.close()
c2.close()
lockscope_py.flush()
lockscope_py.shutdown()
"""
            proc = _run_py_snippet(snippet, env=_base_env(trace_root, run_id))
            self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")

            rep = analyze_run(trace_root / run_id)
            all_evs = [ev for stream in rep.trace.proc_streams.values() for ev in stream]
            snap_errs = [ev for ev in all_evs if ev.t == "app_error" and ev.raw.get("rcx") == 517]
            self.assertGreaterEqual(len(snap_errs), 1, "expected app_error with rcx=517")
            self.assertTrue(
                any(f.classification == "stale_snapshot_upgrade" for f in rep.findings),
                f"expected stale_snapshot_upgrade finding, got {[f.classification for f in rep.findings]}",
            )

    def test_py_demo_two_thread_contention(self) -> None:
        """Run py_demo.py in a subprocess and verify exact blocker attribution & 0 model divergence."""
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            env = _base_env(tdir / "traces", "py-demo")
            proc = subprocess.run(
                [sys.executable, str(EXAMPLES_DIR / "py_demo.py"), "--dir", str(tdir), "--hold-s", "1.1"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            self.assertIn("holder-writer", proc.stdout)

            rep = analyze_run(tdir / "traces" / "py-demo")
            self.assertEqual(rep.trace.integrity.model_divergence, 0)
            warn_findings = [f for f in rep.findings if f.severity in ("warning", "critical")]
            self.assertGreaterEqual(len(warn_findings), 1)
            self.assertEqual(warn_findings[0].classification, "long_write_transaction")
            self.assertEqual(warn_findings[0].subjects["blocker"]["tag"], "holder-writer")

    def test_mp_demo_spawn_and_fork(self) -> None:
        """Run mp_demo.py with spawn (all OSes) and fork (POSIX only) and verify cross-process attribution."""
        methods: tuple[str, ...] = ("spawn", "fork") if sys.platform != "win32" else ("spawn",)
        for method in methods:
            with self.subTest(start_method=method), tempfile.TemporaryDirectory() as td:
                tdir = Path(td)
                env = _base_env(tdir / "traces", "mp-demo")
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(EXAMPLES_DIR / "mp_demo.py"),
                        "--start-method",
                        method,
                        "--dir",
                        str(tdir),
                        "--hold-s",
                        "1.1",
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(proc.returncode, 0, f"[{method}] stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")

                rep = analyze_run(tdir / "traces" / "mp-demo")
                self.assertEqual(rep.trace.integrity.model_divergence, 0)
                # Both worker processes must have distinct proc_ids
                self.assertGreaterEqual(len(rep.trace.processes), 2)
                warn_findings = [f for f in rep.findings if f.severity in ("warning", "critical")]
                self.assertGreaterEqual(len(warn_findings), 1, f"[{method}] expected warning finding")
                self.assertEqual(warn_findings[0].subjects["blocker"]["tag"], "mp-holder")

    def test_sitecustomize_zero_code_unmodified_sqlite3(self) -> None:
        """Verify zero-code launcher + sitecustomize instruments unmodified sqlite3.connect() apps."""
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            trace_root = tdir / "traces"
            db_path = tdir / "unmodified.db"
            run_id = "zero-code-run"

            # Completely unmodified stdlib sqlite3 script (no mention of lockscope!)
            app_script = tdir / "plain_app.py"
            app_script.write_text(
                f"""
import sqlite3
conn = sqlite3.connect({str(db_path)!r})
conn.execute("CREATE TABLE kv (k TEXT, v TEXT)")
conn.execute("INSERT INTO kv VALUES ('a', '1')")
conn.commit()
conn.close()
""",
                encoding="utf-8",
            )

            env = _base_env(trace_root, run_id)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "lockscope_py.launcher",
                    "--dir",
                    str(trace_root),
                    "--run-id",
                    run_id,
                    "--lib",
                    str(LIB_PATH),
                    "--",
                    str(app_script),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")

            run_dir = trace_root / run_id
            bundle = ingest_traces(run_dir)
            self.assertEqual(len(bundle.processes), 1)
            all_evs = [ev for stream in bundle.proc_streams.values() for ev in stream]
            self.assertTrue(any(ev.t == "lock" for ev in all_evs), "expected lock events from unmodified sqlite3 app")
            self.assertTrue(any(ev.t == "stmt_start" for ev in all_evs), "expected stmt_start events from unmodified app")


if __name__ == "__main__":
    unittest.main()
