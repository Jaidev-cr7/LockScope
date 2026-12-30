"""Tests for cli.py and report.py (subcommands, exit codes 0/1/2/3, schema, exports, T3-06)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from lockscope.cli import main

ROOT = Path(__file__).resolve().parents[2]
GOLDEN_DIR = ROOT / "tests" / "fixtures" / "golden"
REPORT_SCHEMA_PATH = ROOT / "schema" / "lockscope-report.schema.json"


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class TestCliAndReport(unittest.TestCase):
    def test_analyze_json_conforms_to_report_schema_and_exit_codes(self) -> None:
        schema = json.loads(REPORT_SCHEMA_PATH.read_text(encoding="utf-8"))

        # Exit code 1: findings >= warning present (two_writers_rollback.jsonl)
        rc, out, err = _run_cli(["analyze", str(GOLDEN_DIR / "two_writers_rollback.jsonl"), "--format", "json"])
        self.assertEqual(rc, 1, err)
        doc = json.loads(out)
        for req in schema["required"]:
            self.assertIn(req, doc)
        self.assertEqual(doc["schema"], "lockscope.report/1")
        for req in schema["properties"]["inputs"]["required"]:
            self.assertIn(req, doc["inputs"])
        for req in schema["properties"]["integrity"]["required"]:
            self.assertIn(req, doc["integrity"])
        for req in schema["properties"]["summary"]["required"]:
            self.assertIn(req, doc["summary"])

        # Exit code 0: healthy trace (all_types.jsonl has no waits/warnings)
        rc0, out0, _ = _run_cli(["analyze", str(GOLDEN_DIR / "all_types.jsonl")])
        self.assertEqual(rc0, 0)
        self.assertIn("Findings: none", out0)

        # Exit code 2: nonexistent input
        rc2, _, err2 = _run_cli(["analyze", "/tmp/lockscope_does_not_exist_xyz.jsonl"])
        self.assertEqual(rc2, 2)
        self.assertIn("error:", err2)

    def test_strict_mode_exit_code_3_on_drops(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "proc-p1.jsonl"
            recs = [
                {
                    "v": 1, "t": "proc_start", "p": "p1", "seq": 0, "ts": 1000, "te": 1000, "tid": 1,
                    "boot_id": "b1", "pid": 1, "start_ticks": 1, "mono_ns": 1000, "real_ns": 1000,
                    "ver": "0.1.0", "sqlite_ver": "3.55.0", "base_vfs": "unix", "mode": "record",
                },
                # Gap seq 1..2 missing!
                {"v": 1, "t": "sleep", "p": "p1", "seq": 3, "ts": 2000, "te": 2000, "us": 10},
            ]
            p.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
            rc, _, _ = _run_cli(["analyze", str(p), "--strict"])
            self.assertEqual(rc, 3)

    def test_all_inspection_and_export_subcommands(self) -> None:
        trace = str(GOLDEN_DIR / "two_writers_rollback.jsonl")

        rc, out, _ = _run_cli(["db", trace])
        self.assertEqual(rc, 0)
        self.assertIn("259:2:9002", out)

        rc, out, _ = _run_cli(["blockers", trace, "--top", "5"])
        self.assertEqual(rc, 0)
        self.assertIn("e8e2a26d0bd2#1", out)

        rc, out, _ = _run_cli(["chains", trace])
        self.assertEqual(rc, 0)
        self.assertIn("e8e2a26d0bd2#2 -> e8e2a26d0bd2#1", out)

        rc, out, _ = _run_cli(["chains", trace, "--dot"])
        self.assertEqual(rc, 0)
        self.assertIn("digraph LockScope", out)

        rc, out, _ = _run_cli(["timeline", trace, "--locks-only"])
        self.assertEqual(rc, 0)
        self.assertIn("RESERVED", out)

        rc, out, _ = _run_cli(["explain", trace])
        self.assertEqual(rc, 0)
        self.assertIn("Facts (observed):", out)
        self.assertIn("Inferences:", out)

        rc, out, _ = _run_cli(["missing", trace])
        self.assertEqual(rc, 0)
        self.assertIn("dropped=0", out)

        rc, out, _ = _run_cli(["export", trace, "--format", "csv"])
        self.assertEqual(rc, 0)
        self.assertIn("wait_id,db_id,waiter", out)

        rc, out, _ = _run_cli(["export", trace, "--format", "chrome-trace"])
        self.assertEqual(rc, 0)
        ct = json.loads(out)
        self.assertIn("traceEvents", ct)
        self.assertGreater(len(ct["traceEvents"]), 5)

        rc, out, _ = _run_cli(["validate", trace])
        self.assertEqual(rc, 0)
        self.assertIn("OK:", out)


if __name__ == "__main__":
    unittest.main()
