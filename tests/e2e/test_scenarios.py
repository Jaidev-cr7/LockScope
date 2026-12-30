"""End-to-end tests for all 10 ground-truth scenarios (S01–S10) and healthy negatives (N1–N9).

Validates every run's:
  1. `ground_truth.jsonl` against `schema/gt.schema.json`.
  2. Every `proc-*.jsonl` (and `os-sampler.jsonl`) against `schema/lockscope-event.schema.json`.
  3. Zero `model_divergence` when replaying per-file rollback/WAL lock state.
  4. Analyzer ingestion (`lockscope.ingest.ingest_directory`) succeeds cleanly with 0 drops.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
for p in (str(ROOT), str(ROOT / "analyzer")):
    if p not in sys.path:
        sys.path.insert(0, p)

from harness.common import validate_gt_record
from harness.scenarios import (
    NEGATIVE_SCENARIOS,
    s01_two_writers,
    s02_mt_same_process,
    s03_multi_process,
    s04_long_write,
    s05_idle_txn,
    s06_stale_snapshot,
    s07_wal_ckpt_starvation,
    s08_competing_readers,
    s09_external_holder,
    s10_repeated_ops,
)
from lockscope.ingest import ingest_traces
from lockscope.merge import merge_traces

LIB_PATH = ROOT / "build" / "liblockscope.so"
GT_SCHEMA = json.loads((ROOT / "schema" / "gt.schema.json").read_text(encoding="utf-8"))
EV_SCHEMA = json.loads(
    (ROOT / "schema" / "lockscope-event.schema.json").read_text(encoding="utf-8")
)
SCALE = float(os.environ.get("LOCKSCOPE_E2E_SCALE", "1.0"))


def _validate_event_record(rec: dict[str, Any]) -> None:
    if rec.get("v") != EV_SCHEMA["properties"]["v"]["const"]:
        raise AssertionError(f"Bad event version: {rec.get('v')!r}")
    t = rec.get("t")
    if t not in EV_SCHEMA["properties"]["t"]["enum"]:
        raise AssertionError(f"Unknown event type: {t!r}")
    for req in EV_SCHEMA["required"]:
        if req not in rec:
            raise AssertionError(f"Event {t!r} missing envelope field {req!r}")
    if rec["te"] < rec["ts"]:
        raise AssertionError(f"Event {t!r} has te < ts: {rec['te']} < {rec['ts']}")
    for req in EV_SCHEMA["record_required_fields"].get(t, []):
        if req not in rec:
            raise AssertionError(f"Event {t!r} missing required field {req!r}")


def _check_model_divergence(events: list[dict[str, Any]]) -> int:
    divergences = 0
    by_proc: dict[str, list[dict[str, Any]]] = {}
    for ev in events:
        p = ev.get("p")
        if p:
            by_proc.setdefault(p, []).append(ev)

    for pevs in by_proc.values():
        pevs.sort(key=lambda e: e["seq"])
        rb_lvl: dict[int, str] = {}
        shm_s: dict[int, int] = {}
        shm_e: dict[int, int] = {}
        for ev in pevs:
            t = ev["t"]
            fn = ev.get("file_no")
            if t == "file_open" and fn is not None:
                rb_lvl[fn] = "NONE"
                shm_s[fn] = 0
                shm_e[fn] = 0
            elif t == "lock" and fn is not None:
                cur = rb_lvl.get(fn, "NONE")
                if ev.get("lvl_before") != cur:
                    divergences += 1
                if ev.get("ok"):
                    rb_lvl[fn] = ev["lvl_req"]
                elif (
                    ev.get("rc") == 5
                    and ev.get("lvl_req") == "EXCLUSIVE"
                    and cur == "RESERVED"
                ):
                    # SQLite unixLock acquires PENDING before failing EXCLUSIVE with BUSY
                    rb_lvl[fn] = "PENDING"
            elif t == "unlock" and fn is not None:
                if ev.get("lvl_before") != rb_lvl.get(fn, "NONE"):
                    divergences += 1
                if ev.get("rc") == 0:
                    rb_lvl[fn] = ev["lvl_to"]
            elif t == "shm_lock" and fn is not None:
                exp_s = shm_s.get(fn, 0)
                exp_e = shm_e.get(fn, 0)
                if ev.get("shadow_shared") != exp_s or ev.get("shadow_excl") != exp_e:
                    divergences += 1
                if ev.get("ok"):
                    mask = ((1 << ev["n"]) - 1) << ev["off"]
                    fl = set(ev.get("fl", []))
                    if "LOCK" in fl and "SHARED" in fl:
                        shm_s[fn] = exp_s | mask
                    elif "LOCK" in fl and "EXCLUSIVE" in fl:
                        shm_e[fn] = exp_e | mask
                    elif "UNLOCK" in fl and "SHARED" in fl:
                        shm_s[fn] = exp_s & ~mask
                    elif "UNLOCK" in fl and "EXCLUSIVE" in fl:
                        shm_e[fn] = exp_e & ~mask
            elif t == "file_close" and fn is not None:
                rb_lvl.pop(fn, None)
                shm_s.pop(fn, None)
                shm_e.pop(fn, None)
    return divergences


class TestAllScenariosE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not LIB_PATH.exists():
            raise unittest.SkipTest(f"{LIB_PATH} not built; run `make ext` first")

    def _verify_run_dir(self, run_dir: Path, *, expect_os_sampler: bool = False) -> None:
        gt_path = run_dir / "ground_truth.jsonl"
        self.assertTrue(gt_path.exists(), f"missing {gt_path}")
        gt_lines = [l for l in gt_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertGreaterEqual(len(gt_lines), 2, f"too few GT records in {gt_path}")
        for raw in gt_lines:
            rec = json.loads(raw)
            validate_gt_record(rec)
            for req in GT_SCHEMA["required"]:
                self.assertIn(req, rec)
            for req in GT_SCHEMA["record_required_fields"][rec["t"]]:
                self.assertIn(req, rec)

        trace_dir = run_dir / "traces"
        jsonl_files = sorted(trace_dir.rglob("*.jsonl"))
        self.assertTrue(jsonl_files, f"no trace JSONL files in {trace_dir}")
        if expect_os_sampler:
            self.assertTrue(
                any(f.name == "os-sampler.jsonl" for f in jsonl_files),
                f"expected os-sampler.jsonl in {trace_dir}",
            )

        all_events: list[dict[str, Any]] = []
        for jf in jsonl_files:
            for line in jf.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                ev = json.loads(line)
                _validate_event_record(ev)
                all_events.append(ev)

        self.assertGreater(len(all_events), 5, f"too few events in {trace_dir}")
        self.assertEqual(
            _check_model_divergence(all_events),
            0,
            f"model_divergence != 0 in {run_dir}",
        )

        # Verify analyzer ingestion + k-way merge succeed cleanly
        bundle = ingest_traces(trace_dir)
        self.assertGreater(len(bundle.processes), 0, f"no processes ingested in {trace_dir}")
        self.assertEqual(
            bundle.integrity.dropped,
            0,
            f"unexpected dropped events in {run_dir}: {bundle.integrity.dropped}",
        )
        merged = merge_traces(bundle)
        self.assertGreater(len(merged.events), 5, f"too few merged events in {run_dir}")

    def test_s01_two_writers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for variant in ("rollback", "wal"):
                with self.subTest(variant=variant):
                    rd = s01_two_writers.run(Path(tmp), seed=1, variant=variant, scale=SCALE)
                    self._verify_run_dir(rd)

    def test_s02_mt_same_process(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rd = s02_mt_same_process.run(Path(tmp), seed=1, variant="wal", scale=SCALE)
            self._verify_run_dir(rd)

    def test_s03_multi_process(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rd = s03_multi_process.run(Path(tmp), seed=1, variant="wal", scale=SCALE)
            self._verify_run_dir(rd)

    def test_s04_long_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rd = s04_long_write.run(Path(tmp), seed=1, variant="wal", scale=SCALE)
            self._verify_run_dir(rd)

    def test_s05_idle_txn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for variant in ("idle_write", "unfinalised_cursor"):
                with self.subTest(variant=variant):
                    rd = s05_idle_txn.run(Path(tmp), seed=1, variant=variant, scale=SCALE)
                    self._verify_run_dir(rd)

    def test_s06_stale_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for variant in ("wal", "rollback"):
                with self.subTest(variant=variant):
                    rd = s06_stale_snapshot.run(Path(tmp), seed=1, variant=variant, scale=SCALE)
                    self._verify_run_dir(rd)

    def test_s07_wal_ckpt_starvation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rd = s07_wal_ckpt_starvation.run(Path(tmp), seed=1, variant="wal", scale=SCALE)
            self._verify_run_dir(rd)

    def test_s08_competing_readers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for variant in ("rollback", "wal"):
                with self.subTest(variant=variant):
                    rd = s08_competing_readers.run(Path(tmp), seed=1, variant=variant, scale=SCALE)
                    self._verify_run_dir(rd)

    def test_s09_external_holder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rd = s09_external_holder.run(Path(tmp), seed=1, variant="wal", scale=SCALE)
            self._verify_run_dir(rd, expect_os_sampler=True)

    def test_s10_repeated_ops(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rd = s10_repeated_ops.run(Path(tmp), seed=1, variant="wal", scale=SCALE)
            self._verify_run_dir(rd)

    def test_negative_workloads_n1_to_n9(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name, fn in NEGATIVE_SCENARIOS.items():
                with self.subTest(negative=name):
                    rd = fn(Path(tmp), seed=1, scale=SCALE)
                    self._verify_run_dir(rd)


if __name__ == "__main__":
    unittest.main()
