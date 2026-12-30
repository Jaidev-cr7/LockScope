"""Tests for waits.py end-to-end replay (ARCHITECTURE.md §12, T3-03)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from lockscope.config import AnalyzerConfig
from lockscope.ingest import ingest_traces
from lockscope.merge import merge_traces
from lockscope.waits import replay_and_reconstruct_waits

ROOT = Path(__file__).resolve().parents[2]
GOLDEN_DIR = ROOT / "tests" / "fixtures" / "golden"


def _write_jsonl(path: Path, records: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records),
        encoding="utf-8",
    )


class TestWaitsReplay(unittest.TestCase):
    def test_golden_two_writers_rollback(self) -> None:
        bundle = ingest_traces(GOLDEN_DIR / "two_writers_rollback.jsonl")
        merged = merge_traces(bundle)
        res = replay_and_reconstruct_waits(merged)

        self.assertEqual(res.model_divergence, 0)
        self.assertEqual(len(res.waits), 1)
        w = res.waits[0]
        self.assertEqual(w.waiter, ("e8e2a26d0bd2", 2))
        self.assertEqual(w.db_id, "259:2:9002")
        self.assertEqual(w.resource, "rollback")
        self.assertEqual(w.level_req, "RESERVED")
        self.assertEqual(w.outcome, "resolved")
        self.assertEqual(w.intent, "wait")
        self.assertEqual(len(w.attempts), 3)
        self.assertEqual(len(w.sleeps), 3)
        self.assertFalse(w.unexplained)
        self.assertAlmostEqual(w.duration_ms, 1205.0033, places=2)

        self.assertEqual(len(w.blockers), 1)
        b = w.blockers[0]
        self.assertEqual(b.holder, ("e8e2a26d0bd2", 1))
        self.assertEqual(b.holder_level, "RESERVED")
        self.assertEqual(b.certainty, "exact")

    def test_golden_wal_ckpt_starvation(self) -> None:
        bundle = ingest_traces(GOLDEN_DIR / "wal_ckpt_starvation.jsonl")
        merged = merge_traces(bundle)
        res = replay_and_reconstruct_waits(merged)

        self.assertEqual(res.model_divergence, 0)
        self.assertEqual(len(res.waits), 1)
        w = res.waits[0]
        self.assertEqual(w.waiter, ("116f7d457ec9", 2))
        self.assertEqual(w.db_id, "259:2:9003")
        self.assertEqual(w.resource, "WAL:READ1")
        self.assertEqual(w.level_req, "EXCLUSIVE")
        self.assertEqual(w.outcome, "resolved")
        self.assertEqual(len(w.attempts), 1)
        self.assertEqual(len(w.sleeps), 1)
        self.assertAlmostEqual(w.duration_ms, 505.0012, places=2)

        self.assertEqual(len(w.blockers), 1)
        b = w.blockers[0]
        self.assertEqual(b.holder, ("116f7d457ec9", 1))
        self.assertEqual(b.holder_level, "READ1:SHARED")
        self.assertEqual(b.certainty, "exact")

    def test_blind_window_caps_certainty_and_unexplained_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "proc-p1.jsonl"
            recs = [
                {
                    "v": 1, "t": "proc_start", "p": "p1", "seq": 0, "ts": 1000, "te": 1000, "tid": 1,
                    "boot_id": "b1", "pid": 1, "start_ticks": 10, "mono_ns": 1000, "real_ns": 1000,
                    "ver": "0.1.0", "sqlite_ver": "3.55.0", "base_vfs": "unix", "mode": "record",
                },
                {"v": 1, "t": "db_open", "p": "p1", "seq": 1, "ts": 1010, "te": 1010, "db_no": 1, "db_id": "8:1:1", "path": "/tmp/a.db", "dev": 1, "ino": 1},
                {"v": 1, "t": "file_open", "p": "p1", "seq": 2, "ts": 1020, "te": 1020, "file_no": 1, "db_no": 1, "role": "main_db", "flags": 6, "rc": 0},
                {"v": 1, "t": "conn_open", "p": "p1", "seq": 3, "ts": 1030, "te": 1030, "conn_no": 1, "tid_open": 1},
                {"v": 1, "t": "conn_bind", "p": "p1", "seq": 4, "ts": 1040, "te": 1040, "conn_no": 1, "file_no": 1, "db_no": 1, "via": "file_pointer"},
                # Unexplained conflict: conn 1 fails RESERVED with nobody instrumented holding it!
                {
                    "v": 1, "t": "lock", "p": "p1", "seq": 5, "ts": 2000, "te": 2100,
                    "file_no": 1, "db_no": 1, "conn_no": 1, "lvl_req": "RESERVED",
                    "lvl_before": "NONE", "rc": 5, "ok": False, "ctx": "N",
                },
                {"v": 1, "t": "app_error", "p": "p1", "seq": 6, "ts": 2500, "te": 2500, "conn_no": 1, "rc": 5, "msg": "busy"},
                # Now create a blind window (drop_report covering ts 3000..5000) and a blocked wait inside it
                {"v": 1, "t": "file_open", "p": "p1", "seq": 7, "ts": 2600, "te": 2600, "file_no": 2, "db_no": 1, "role": "main_db", "flags": 6, "rc": 0},
                {"v": 1, "t": "conn_open", "p": "p1", "seq": 8, "ts": 2610, "te": 2610, "conn_no": 2, "tid_open": 2},
                {"v": 1, "t": "conn_bind", "p": "p1", "seq": 9, "ts": 2620, "te": 2620, "conn_no": 2, "file_no": 2, "db_no": 1, "via": "file_pointer"},
                {
                    "v": 1, "t": "lock", "p": "p1", "seq": 10, "ts": 2700, "te": 2800,
                    "file_no": 1, "db_no": 1, "conn_no": 1, "lvl_req": "RESERVED",
                    "lvl_before": "NONE", "rc": 0, "ok": True, "ctx": "N",
                },
                # seq 11 missing -> gap [2800, 4000]
                {
                    "v": 1, "t": "lock", "p": "p1", "seq": 12, "ts": 4000, "te": 4100,
                    "file_no": 2, "db_no": 1, "conn_no": 2, "lvl_req": "RESERVED",
                    "lvl_before": "NONE", "rc": 5, "ok": False, "ctx": "N",
                },
                {
                    "v": 1, "t": "drop_report", "p": "p1", "seq": 13, "ts": 4200, "te": 4200,
                    "first_seq": 11, "last_seq": 11, "counts": {"INFO": 1}, "since_ns": 2800,
                },
            ]
            _write_jsonl(p, recs)
            bundle = ingest_traces(p)
            merged = merge_traces(bundle)
            res = replay_and_reconstruct_waits(merged, AnalyzerConfig())

            self.assertEqual(len(res.waits), 2)
            w_unexp = res.waits[0]
            self.assertTrue(w_unexp.unexplained)
            self.assertEqual(w_unexp.outcome, "abandoned")

            w_blind = res.waits[1]
            self.assertEqual(w_blind.outcome, "open_at_end")
            self.assertIn("blind_window", w_blind.limits)
            self.assertEqual(len(w_blind.blockers), 1)
            self.assertEqual(w_blind.blockers[0].certainty, "possible")

    def test_probe_hint_and_chkres(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "proc-p2.jsonl"
            recs = [
                {
                    "v": 1, "t": "proc_start", "p": "p2", "seq": 0, "ts": 100, "te": 100, "tid": 1,
                    "boot_id": "b1", "pid": 1, "start_ticks": 10, "mono_ns": 100, "real_ns": 100,
                    "ver": "0.1.0", "sqlite_ver": "3.55.0", "base_vfs": "unix", "mode": "record",
                },
                {"v": 1, "t": "db_open", "p": "p2", "seq": 1, "ts": 110, "te": 110, "db_no": 1, "db_id": "8:1:2", "path": "/tmp/b.db", "dev": 1, "ino": 2},
                {"v": 1, "t": "file_open", "p": "p2", "seq": 2, "ts": 120, "te": 120, "file_no": 1, "db_no": 1, "role": "main_db", "flags": 6, "rc": 0},
                {"v": 1, "t": "conn_open", "p": "p2", "seq": 3, "ts": 130, "te": 130, "conn_no": 1, "tid_open": 1},
                {"v": 1, "t": "conn_bind", "p": "p2", "seq": 4, "ts": 140, "te": 140, "conn_no": 1, "file_no": 1, "db_no": 1, "via": "file_pointer"},
                {"v": 1, "t": "chkres", "p": "p2", "seq": 5, "ts": 150, "te": 150, "file_no": 1, "db_no": 1, "conn_no": 1, "held": True, "rc": 0},
                {
                    "v": 1, "t": "lock", "p": "p2", "seq": 6, "ts": 160, "te": 170,
                    "file_no": 1, "db_no": 1, "conn_no": 1, "lvl_req": "EXCLUSIVE",
                    "lvl_before": "NONE", "rc": 5, "ok": False, "ctx": "N", "probe_hint": True,
                },
            ]
            _write_jsonl(p, recs)
            res = replay_and_reconstruct_waits(merge_traces(ingest_traces(p)))
            self.assertEqual(res.probes, ["p2:5"])
            self.assertEqual(len(res.waits), 1)
            self.assertEqual(res.waits[0].intent, "probe")


if __name__ == "__main__":
    unittest.main()
