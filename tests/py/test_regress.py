"""Regression test suite replaying frozen edge-case fixtures in tests/fixtures/regress/."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
for p in (str(ROOT), str(ROOT / "analyzer")):
    if p not in sys.path:
        sys.path.insert(0, p)

from lockscope.classify import analyze_run

REGRESS_DIR = ROOT / "tests" / "fixtures" / "regress"


class TestRegressionFixtures(unittest.TestCase):
    def test_r01_pending_inference_zero_divergence(self) -> None:
        """R01: Rollback RESERVED -> PENDING on failed EXCLUSIVE yields 0 model_divergence."""
        report = analyze_run(REGRESS_DIR / "R01-pending-inference")
        self.assertEqual(report.trace.integrity.model_divergence, 0)
        self.assertGreaterEqual(len(report.replay.waits), 1)
        wait = report.replay.waits[0]
        blocker_tags = {
            report.trace.conn_tags.get(b.holder, "")
            for b in wait.blockers
            if isinstance(b.holder, tuple)
        }
        self.assertIn("reader-R", blocker_tags)

    def test_r02_multi_stmt_long_write(self) -> None:
        """R02: Multi-statement write loop with low instantaneous active_frac -> long_write_transaction."""
        report = analyze_run(REGRESS_DIR / "R02-multi-stmt-long-write")
        self.assertEqual(report.trace.integrity.model_divergence, 0)
        causes = [f.classification for f in report.findings if f.severity in ("warning", "critical")]
        self.assertIn("long_write_transaction", causes, f"findings={report.findings}")
        self.assertNotIn("unknown", causes)

    def test_r03_unfinalised_cursor_boundary(self) -> None:
        """R03: SELECT cursor closed microseconds before xUnlock still classified as idle_transaction."""
        report = analyze_run(REGRESS_DIR / "R03-unfinalised-cursor-boundary")
        self.assertEqual(report.trace.integrity.model_divergence, 0)
        causes = [f.classification for f in report.findings if f.severity in ("warning", "critical")]
        self.assertIn("idle_transaction", causes, f"findings={report.findings}")

    def test_r04_incomplete_stream_blind_window(self) -> None:
        """R04: Seq gaps + drop_report -> explicit blind_windows, confidence capped <= medium."""
        report = analyze_run(REGRESS_DIR / "R04-incomplete-stream-blind-window")
        self.assertGreater(report.trace.integrity.dropped, 0)
        self.assertGreater(len(report.trace.integrity.blind_windows), 0)
        for f in report.findings:
            self.assertNotEqual(
                f.confidence.level,
                "high",
                f"finding {f.id} should not have high confidence across a blind window: {f.confidence}",
            )

    def test_r05_short_handoff_transient(self) -> None:
        """R05: 1ms transient handoff does not pollute the primary blocker set."""
        report = analyze_run(REGRESS_DIR / "R05-short-handoff-transient")
        self.assertEqual(report.trace.integrity.model_divergence, 0)
        self.assertGreaterEqual(len(report.findings), 1)
        primary_tags: set[str] = set()
        for f in report.findings:
            if f.severity in ("warning", "critical"):
                for blk in f.subjects.get("blockers", []):
                    if isinstance(blk, dict) and blk.get("tag"):
                        primary_tags.add(str(blk["tag"]))
        self.assertIn("holder-A", primary_tags, f"findings={report.findings}")
        self.assertNotIn("transient-B", primary_tags, f"transient-B polluted blockers: {report.findings}")


if __name__ == "__main__":
    unittest.main()
