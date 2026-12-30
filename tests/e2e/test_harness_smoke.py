"""Smoke tests for the ground-truth harness core (T3-H1)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from harness.common import (
    EventPipe,
    GroundTruthLogger,
    PipeBarrier,
    RunContext,
    WorkerSpec,
    validate_gt_record,
)


def _load_gt_schema() -> dict:
    return json.loads((ROOT / "schema" / "gt.schema.json").read_text(encoding="utf-8"))


class TestHarnessSmoke(unittest.TestCase):
    def test_gt_logger_matches_schema(self) -> None:
        schema = _load_gt_schema()
        with tempfile.TemporaryDirectory() as tmp:
            gt_path = Path(tmp) / "ground_truth.jsonl"
            with GroundTruthLogger(gt_path) as gt:
                gt.log_run(
                    scenario="s01_two_writers",
                    variant="wal_default",
                    seed=42,
                    db_path=Path(tmp) / "test.db",
                    journal_mode="WAL",
                    expected={"cause": "long_write_txn"},
                )
                gt.log_worker(
                    worker="holder",
                    pid=os.getpid(),
                    role="holder",
                    conn_label="worker-A",
                    tid=os.getpid(),
                )
                gt.log_step(
                    worker="holder",
                    op="begin_write",
                    sql="BEGIN IMMEDIATE",
                )
                gt.log_expect_wait(
                    victim="worker-B",
                    blockers=["worker-A"],
                    blocker_kind="conn",
                    cause="long_write_txn",
                    min_wait_ms=50,
                    severity_expected="warning",
                )
                gt.log_expect_none(reason="smoke coverage")

            lines = gt_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 5)
            prev_ts = 0
            for raw in lines:
                rec = json.loads(raw)
                # Validate against harness validator AND schema/gt.schema.json directly
                validate_gt_record(rec)
                for req in schema["required"]:
                    self.assertIn(req, rec)
                self.assertEqual(rec["v"], schema["properties"]["v"]["const"])
                self.assertIn(rec["t"], schema["properties"]["t"]["enum"])
                self.assertGreaterEqual(rec["ts"], prev_ts)
                prev_ts = rec["ts"]
                for req in schema["record_required_fields"][rec["t"]]:
                    self.assertIn(req, rec)

    def test_gt_logger_rejects_invalid_type(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with GroundTruthLogger(Path(tmp) / "gt.jsonl") as gt:
                with self.assertRaises(ValueError):
                    gt.emit("gt_bogus")

    def test_pipe_barrier_two_processes(self) -> None:
        """Synchronize two independent child processes purely via OS pipes."""
        barrier = PipeBarrier(parties=2)
        worker_code = (
            "import os, sys, json\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from harness.common import EventPipe\n"
            "idx = int(sys.argv[1])\n"
            "r_fd = int(sys.argv[2])\n"
            "w_fd = int(sys.argv[3])\n"
            "to_coord = EventPipe(r_fd=None, w_fd=w_fd)\n"
            "from_coord = EventPipe(r_fd=r_fd, w_fd=None)\n"
            "to_coord.send({'party': idx, 'pid': os.getpid(), 'round': 1})\n"
            "rel = from_coord.recv(timeout_s=5.0)\n"
            "assert rel['event'] == 'release' and rel['token'] == 'r1'\n"
            "to_coord.send({'party': idx, 'pid': os.getpid(), 'round': 2})\n"
            "rel2 = from_coord.recv(timeout_s=5.0)\n"
            "assert rel2['event'] == 'release' and rel2['token'] == 'r2'\n"
            "print(f'ok:{idx}:{os.getpid()}')\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            with RunContext(run_id="smoke_barrier", base_dir=tmp, seed=7) as ctx:
                for i in range(2):
                    r_fd = barrier._from_coord[i].r_fd
                    w_fd = barrier._to_coord[i].w_fd
                    assert r_fd is not None and w_fd is not None
                    spec = WorkerSpec(
                        name=f"w{i}",
                        cmd=[sys.executable, "-c", worker_code, str(i), str(r_fd), str(w_fd)],
                        instrumented=False,
                    )
                    ctx.launch_worker(spec, pass_fds=(r_fd, w_fd))

                r1 = barrier.coordinate_round(token="r1", timeout_s=5.0)
                self.assertEqual(len(r1), 2)
                self.assertEqual({m["party"] for m in r1}, {0, 1})
                r2 = barrier.coordinate_round(token="r2", timeout_s=5.0)
                self.assertEqual({m["round"] for m in r2}, {2})

                results = ctx.wait_all(timeout_s=5.0)
                for rc, out, err in results:
                    self.assertEqual(rc, 0, msg=f"worker stderr: {err}")
                    self.assertTrue(out.strip().startswith("ok:"))
        barrier.close()


if __name__ == "__main__":
    unittest.main()
