"""Tests for evaluate.py ground-truth scoring (EVENT_SCHEMA.md §3.6, T3-08)."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import tempfile
import unittest

from lockscope.evaluate import evaluate_report, evaluate_run_dir, evaluate_suite

ROOT = Path(__file__).resolve().parents[2]
GOLDEN_DIR = ROOT / "tests" / "fixtures" / "golden"


def _write_jsonl(path: Path, records: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records),
        encoding="utf-8",
    )


class TestEvaluate(unittest.TestCase):
    def test_exact_scoring_on_positive_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rdir = Path(td) / "run_pos"
            rdir.mkdir()
            shutil.copy(GOLDEN_DIR / "two_writers_rollback.jsonl", rdir / "proc-e8e2a26d0bd2.jsonl")
            _write_jsonl(rdir / "ground_truth.jsonl", [
                {"v": 1, "t": "gt_run", "ts": 1000, "scenario": "two_writers", "variant": "rollback", "seed": 1, "db_path": "/tmp/two.db", "journal_mode": "delete"},
                {"v": 1, "t": "gt_worker", "ts": 1001, "worker": "writer_A", "pid": 2001, "role": "holder", "conn_label": "conn-1"},
                {"v": 1, "t": "gt_worker", "ts": 1002, "worker": "writer_B", "pid": 2001, "role": "victim", "conn_label": "conn-2"},
                {
                    "v": 1, "t": "gt_expect_wait", "ts": 1003,
                    "victim": "writer_B", "blockers": ["writer_A"], "blocker_kind": "conn",
                    "cause": "long_write_transaction", "min_wait_ms": 500, "severity_expected": "warning",
                },
            ])

            ev = evaluate_run_dir(rdir)
            self.assertEqual(ev.blocker_exact_accuracy, 1.0)
            self.assertEqual(ev.blocker_partial_accuracy, 1.0)
            self.assertEqual(ev.cause_accuracy, 1.0)
            self.assertEqual(ev.false_blame_rate, 0.0)
            self.assertEqual(ev.confusion_matrix, {"long_write_transaction": {"long_write_transaction": 1}})

    def test_healthy_run_and_suite_evaluation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Healthy run
            hdir = root / "run_healthy"
            hdir.mkdir()
            shutil.copy(GOLDEN_DIR / "all_types.jsonl", hdir / "proc-76937469e0c5.jsonl")
            _write_jsonl(hdir / "ground_truth.jsonl", [
                {"v": 1, "t": "gt_run", "ts": 1000, "scenario": "healthy", "variant": "wal", "seed": 1, "db_path": "/tmp/test.db", "journal_mode": "wal"},
                {"v": 1, "t": "gt_expect_none", "ts": 1001, "reason": "single writer no contention"},
            ])

            # Positive WAL checkpoint run
            wdir = root / "run_ckpt"
            wdir.mkdir()
            shutil.copy(GOLDEN_DIR / "wal_ckpt_starvation.jsonl", wdir / "proc-116f7d457ec9.jsonl")
            _write_jsonl(wdir / "ground_truth.jsonl", [
                {"v": 1, "t": "gt_run", "ts": 1000, "scenario": "ckpt_starvation", "variant": "wal", "seed": 2, "db_path": "/tmp/wal.db", "journal_mode": "wal"},
                {"v": 1, "t": "gt_worker", "ts": 1001, "worker": "reader", "pid": 3001, "role": "reader", "conn_label": "old-reader"},
                {"v": 1, "t": "gt_worker", "ts": 1002, "worker": "ckpt", "pid": 3001, "role": "checkpointer", "conn_label": "checkpointer"},
                {
                    "v": 1, "t": "gt_expect_wait", "ts": 1003,
                    "victim": "ckpt", "blockers": ["reader"], "blocker_kind": "conn",
                    "cause": "wal_checkpoint_starvation", "min_wait_ms": 200, "severity_expected": "warning",
                },
            ])

            suite = evaluate_suite(root)
            self.assertEqual(suite["runs_evaluated"], 2)
            self.assertEqual(suite["blocker_exact_accuracy"], 1.0)
            self.assertEqual(suite["cause_accuracy"], 1.0)
            self.assertEqual(suite["false_blame_rate"], 0.0)
            self.assertEqual(suite["healthy_run_alarm_rate"], 0.0)

    def test_false_blame_and_confusion_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gt = Path(td) / "ground_truth.jsonl"
            _write_jsonl(gt, [
                {"v": 1, "t": "gt_run", "ts": 1000, "scenario": "test", "variant": "v", "seed": 1, "db_path": "/tmp/x.db", "journal_mode": "delete"},
                {"v": 1, "t": "gt_worker", "ts": 1001, "worker": "real_holder", "pid": 1, "role": "holder", "conn_label": "c1"},
                {"v": 1, "t": "gt_worker", "ts": 1002, "worker": "bystander", "pid": 1, "role": "bystander", "conn_label": "c3"},
                {"v": 1, "t": "gt_worker", "ts": 1003, "worker": "victim", "pid": 1, "role": "victim", "conn_label": "c2"},
                {
                    "v": 1, "t": "gt_expect_wait", "ts": 1004,
                    "victim": "victim", "blockers": ["real_holder"], "blocker_kind": "conn",
                    "cause": "idle_transaction", "min_wait_ms": 100, "severity_expected": "warning",
                },
            ])
            fake_report = {
                "inputs": {"run_id": "synthetic"},
                "findings": [
                    {
                        "id": "F1",
                        "classification": "long_write_transaction",
                        "severity": "warning",
                        "subjects": {
                            "blocker": {"kind": "conn", "tag": "c3", "key": "p1#3"},
                            "victims": [{"kind": "conn", "tag": "c2", "key": "p1#2"}],
                        },
                    }
                ],
            }
            ev = evaluate_report(fake_report, gt)
            self.assertEqual(ev.blocker_exact_accuracy, 0.0)
            self.assertEqual(ev.cause_accuracy, 0.0)
            self.assertEqual(ev.false_blame_rate, 1.0)
            self.assertEqual(ev.confusion_matrix, {"idle_transaction": {"long_write_transaction": 1}})


if __name__ == "__main__":
    unittest.main()
