"""Tests for classify.py (R1-R5, healthy negatives, facts/inferences, confidence, T3-05)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from lockscope.classify import _compute_confidence, analyze_run
from lockscope.config import AnalyzerConfig

ROOT = Path(__file__).resolve().parents[2]
GOLDEN_DIR = ROOT / "tests" / "fixtures" / "golden"


def _write_jsonl(path: Path, records: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records),
        encoding="utf-8",
    )


def _setup_two_conns(p: str = "p1", db_id: str = "8:1:100") -> list[dict]:
    return [
        {
            "v": 1, "t": "proc_start", "p": p, "seq": 0, "ts": 1_000_000_000, "te": 1_000_000_000, "tid": 1,
            "boot_id": "boot-1", "pid": 100, "start_ticks": 10, "mono_ns": 1_000_000_000, "real_ns": 1_000_000_000,
            "ver": "0.1.0", "sqlite_ver": "3.55.0", "base_vfs": "unix", "mode": "record",
        },
        {"v": 1, "t": "db_open", "p": p, "seq": 1, "ts": 1_000_000_100, "te": 1_000_000_100, "db_no": 1, "db_id": db_id, "path": "/tmp/c.db", "dev": 1, "ino": 100},
        {"v": 1, "t": "file_open", "p": p, "seq": 2, "ts": 1_000_000_200, "te": 1_000_000_200, "file_no": 1, "db_no": 1, "role": "main_db", "flags": 6, "rc": 0},
        {"v": 1, "t": "conn_open", "p": p, "seq": 3, "ts": 1_000_000_300, "te": 1_000_000_300, "conn_no": 1, "tid_open": 1},
        {"v": 1, "t": "conn_bind", "p": p, "seq": 4, "ts": 1_000_000_400, "te": 1_000_000_400, "conn_no": 1, "file_no": 1, "db_no": 1, "via": "file_pointer"},
        {"v": 1, "t": "conn_tag", "p": p, "seq": 5, "ts": 1_000_000_500, "te": 1_000_000_500, "conn_no": 1, "tag": "holder"},
        {"v": 1, "t": "file_open", "p": p, "seq": 6, "ts": 1_000_000_600, "te": 1_000_000_600, "file_no": 2, "db_no": 1, "role": "main_db", "flags": 6, "rc": 0},
        {"v": 1, "t": "conn_open", "p": p, "seq": 7, "ts": 1_000_000_700, "te": 1_000_000_700, "conn_no": 2, "tid_open": 2},
        {"v": 1, "t": "conn_bind", "p": p, "seq": 8, "ts": 1_000_000_800, "te": 1_000_000_800, "conn_no": 2, "file_no": 2, "db_no": 1, "via": "file_pointer"},
        {"v": 1, "t": "conn_tag", "p": p, "seq": 9, "ts": 1_000_000_900, "te": 1_000_000_900, "conn_no": 2, "tag": "victim"},
    ]


class TestClassify(unittest.TestCase):
    def _assert_hygiene(self, findings: list) -> None:
        for f in findings:
            self.assertNotIn("proven", f.explanation.lower())
            for fact in f.facts:
                self.assertNotIn("proven", fact.text.lower())
            for inf in f.inferences:
                self.assertNotIn("proven", inf.claim.lower())
                self.assertTrue(inf.rule)
                self.assertTrue(inf.basis)

    def test_r1_long_write_transaction_golden(self) -> None:
        rep = analyze_run(GOLDEN_DIR / "two_writers_rollback.jsonl")
        self._assert_hygiene(rep.findings)
        self.assertEqual(len(rep.findings), 1)
        f = rep.findings[0]
        self.assertEqual(f.classification, "long_write_transaction")
        self.assertEqual(f.confidence.level, "high")
        self.assertEqual(f.subjects["blocker"]["tag"], "conn-1")
        self.assertTrue(f.facts)
        self.assertEqual(f.inferences[0].rule, "R1")

    def test_r4_wal_checkpoint_starvation_golden(self) -> None:
        # In golden wal_ckpt_starvation.jsonl, old-reader holds READ1 for 3000ms (>= 2000ms)
        rep = analyze_run(GOLDEN_DIR / "wal_ckpt_starvation.jsonl")
        self._assert_hygiene(rep.findings)
        self.assertEqual(len(rep.findings), 1)
        f = rep.findings[0]
        self.assertEqual(f.classification, "wal_checkpoint_starvation")
        self.assertEqual(f.confidence.level, "high")
        self.assertIn("wal_peek_corroborates:+0.10", f.confidence.factors)
        self.assertEqual(f.subjects["blocker"]["tag"], "old-reader")

    def test_r2_idle_transaction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "proc-p1.jsonl"
            recs = _setup_two_conns()
            t0 = 2_000_000_000
            seq = len(recs)
            # Holder opens write txn, finishes stmt quickly (active_after=0, txn=WRITE), then stays idle for 1200ms
            recs.append({"v": 1, "t": "sql_def", "p": "p1", "seq": seq, "ts": t0, "te": t0, "sql_id": "aaaa", "len": 15, "truncated": False, "text": "UPDATE t SET x=1"}); seq += 1
            recs.append({"v": 1, "t": "stmt_start", "p": "p1", "seq": seq, "ts": t0 + 100, "te": t0 + 100, "conn_no": 1, "stmt_no": 1, "sql_id": "aaaa", "txn": "WRITE", "active_after": 1}); seq += 1
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": t0 + 200, "te": t0 + 500, "file_no": 1, "db_no": 1, "conn_no": 1, "lvl_req": "RESERVED", "lvl_before": "NONE", "rc": 0, "ok": True, "ctx": "S", "stmt_no": 1, "active": 1, "txn": "WRITE"}); seq += 1
            recs.append({"v": 1, "t": "stmt_end", "p": "p1", "seq": seq, "ts": t0 + 10_000_000, "te": t0 + 10_000_000, "conn_no": 1, "stmt_no": 1, "dur_ns": 9_999_900, "txn": "WRITE", "active_after": 0}); seq += 1
            # Victim waits from +100ms to +1200ms
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": t0 + 100_000_000, "te": t0 + 100_001_000, "file_no": 2, "db_no": 1, "conn_no": 2, "lvl_req": "RESERVED", "lvl_before": "NONE", "rc": 5, "ok": False, "ctx": "N"}); seq += 1
            recs.append({"v": 1, "t": "sleep", "p": "p1", "seq": seq, "ts": t0 + 100_002_000, "te": t0 + 100_002_000, "conn_no": 2, "us": 500000}); seq += 1
            recs.append({"v": 1, "t": "unlock", "p": "p1", "seq": seq, "ts": t0 + 1_200_000_000, "te": t0 + 1_200_001_000, "file_no": 1, "db_no": 1, "conn_no": 1, "lvl_to": "NONE", "lvl_before": "RESERVED", "rc": 0, "ctx": "N", "active": 0, "txn": "NONE"}); seq += 1
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": t0 + 1_201_000_000, "te": t0 + 1_201_001_000, "file_no": 2, "db_no": 1, "conn_no": 2, "lvl_req": "RESERVED", "lvl_before": "NONE", "rc": 0, "ok": True, "ctx": "N"}); seq += 1
            _write_jsonl(p, recs)

            rep = analyze_run(p)
            self._assert_hygiene(rep.findings)
            self.assertEqual(len(rep.findings), 1)
            self.assertEqual(rep.findings[0].classification, "idle_transaction")
            self.assertEqual(rep.findings[0].inferences[0].rule, "R2")

    def test_r3_stale_snapshot_wal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "proc-p1.jsonl"
            recs = _setup_two_conns()
            t0 = 2_000_000_000
            seq = len(recs)
            recs.append({"v": 1, "t": "shm_lock", "p": "p1", "seq": seq, "ts": t0, "te": t0 + 1000, "file_no": 2, "db_no": 1, "conn_no": 2, "off": 3, "n": 1, "fl": ["LOCK", "SHARED"], "rc": 0, "ok": True, "ctx": "S", "shadow_shared": 0, "shadow_excl": 0}); seq += 1
            recs.append({"v": 1, "t": "shm_lock", "p": "p1", "seq": seq, "ts": t0 + 10_000_000, "te": t0 + 10_001_000, "file_no": 1, "db_no": 1, "conn_no": 1, "off": 0, "n": 1, "fl": ["LOCK", "EXCLUSIVE"], "rc": 0, "ok": True, "ctx": "S", "shadow_shared": 0, "shadow_excl": 0}); seq += 1
            recs.append({"v": 1, "t": "shm_lock", "p": "p1", "seq": seq, "ts": t0 + 15_000_000, "te": t0 + 15_001_000, "file_no": 1, "db_no": 1, "conn_no": 1, "off": 0, "n": 1, "fl": ["UNLOCK", "EXCLUSIVE"], "rc": 0, "ok": True, "ctx": "S", "shadow_shared": 0, "shadow_excl": 1}); seq += 1
            recs.append({"v": 1, "t": "shm_lock", "p": "p1", "seq": seq, "ts": t0 + 20_000_000, "te": t0 + 20_001_000, "file_no": 2, "db_no": 1, "conn_no": 2, "off": 0, "n": 1, "fl": ["LOCK", "EXCLUSIVE"], "rc": 0, "ok": True, "ctx": "S", "shadow_shared": 8, "shadow_excl": 0}); seq += 1
            recs.append({"v": 1, "t": "shm_lock", "p": "p1", "seq": seq, "ts": t0 + 21_000_000, "te": t0 + 21_001_000, "file_no": 2, "db_no": 1, "conn_no": 2, "off": 0, "n": 1, "fl": ["UNLOCK", "EXCLUSIVE"], "rc": 0, "ok": True, "ctx": "S", "shadow_shared": 8, "shadow_excl": 1}); seq += 1
            recs.append({"v": 1, "t": "app_error", "p": "p1", "seq": seq, "ts": t0 + 21_500_000, "te": t0 + 21_500_000, "conn_no": 2, "rc": 5, "rcx": 517, "msg": "database is locked"}); seq += 1
            _write_jsonl(p, recs)

            rep = analyze_run(p)
            self._assert_hygiene(rep.findings)
            self.assertEqual(len(rep.findings), 1)
            f = rep.findings[0]
            self.assertEqual(f.classification, "stale_snapshot_upgrade")
            self.assertEqual(f.confidence.level, "high")
            self.assertIn("app_error_matches:+0.15", f.confidence.factors)

    def test_r5_external_holder_with_and_without_os_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            recs = _setup_two_conns()
            t0 = 2_000_000_000
            seq = len(recs)
            # Unexplained wait of 300ms by conn 2
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": t0, "te": t0 + 1000, "file_no": 2, "db_no": 1, "conn_no": 2, "lvl_req": "RESERVED", "lvl_before": "NONE", "rc": 5, "ok": False, "ctx": "N"}); seq += 1
            recs.append({"v": 1, "t": "sleep", "p": "p1", "seq": seq, "ts": t0 + 2000, "te": t0 + 2000, "conn_no": 2, "us": 300000}); seq += 1
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": t0 + 300_000_000, "te": t0 + 300_001_000, "file_no": 2, "db_no": 1, "conn_no": 2, "lvl_req": "RESERVED", "lvl_before": "NONE", "rc": 0, "ok": True, "ctx": "N"}); seq += 1
            _write_jsonl(tdir / "proc-p1.jsonl", recs)

            # Without OS evidence -> low confidence + no_os_evidence limit
            rep_no_os = analyze_run(tdir, use_os=False)
            self._assert_hygiene(rep_no_os.findings)
            self.assertEqual(rep_no_os.findings[0].classification, "external_holder")
            self.assertEqual(rep_no_os.findings[0].confidence.level, "low")
            self.assertIn("no_os_evidence", rep_no_os.findings[0].limits)

            # With 2 OS snapshots from uninstrumented PID 9999 -> external_holder with PID 9999
            _write_jsonl(tdir / "os-sampler.jsonl", [
                {
                    "v": 1, "t": "os_snapshot", "src": "sampler", "seq": 0, "ts": t0 + 50_000_000, "te": t0 + 50_000_000,
                    "db_id": "8:1:100", "boot_id": "boot-1",
                    "locks": [{"kind": "POSIX", "mode": "WRITE", "pid": 9999, "pid_ns_ok": True, "file": "db", "start": 1073741825, "end": 1073741825, "decoded": "RESERVED", "waiting": False, "comm": "sqlite3"}],
                    "gaps": [],
                },
                {
                    "v": 1, "t": "os_snapshot", "src": "sampler", "seq": 1, "ts": t0 + 150_000_000, "te": t0 + 150_000_000,
                    "db_id": "8:1:100", "boot_id": "boot-1",
                    "locks": [{"kind": "POSIX", "mode": "WRITE", "pid": 9999, "pid_ns_ok": True, "file": "db", "start": 1073741825, "end": 1073741825, "decoded": "RESERVED", "waiting": False, "comm": "sqlite3"}],
                    "gaps": [],
                },
            ])
            rep_os = analyze_run(tdir, use_os=True)
            self._assert_hygiene(rep_os.findings)
            f = rep_os.findings[0]
            self.assertEqual(f.classification, "external_holder")
            self.assertEqual(f.subjects["blocker"]["pid"], 9999)
            self.assertGreater(f.confidence.score, rep_no_os.findings[0].confidence.score)

    def test_healthy_negative_zero_warnings_and_confidence_monotonicity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "proc-p1.jsonl"
            recs = _setup_two_conns()
            t0 = 2_000_000_000
            seq = len(recs)
            # Short 5ms resolved wait (< min_wait_ms=50ms)
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": t0, "te": t0 + 1000, "file_no": 1, "db_no": 1, "conn_no": 1, "lvl_req": "RESERVED", "lvl_before": "NONE", "rc": 0, "ok": True, "ctx": "N"}); seq += 1
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": t0 + 1_000_000, "te": t0 + 1_001_000, "file_no": 2, "db_no": 1, "conn_no": 2, "lvl_req": "RESERVED", "lvl_before": "NONE", "rc": 5, "ok": False, "ctx": "N"}); seq += 1
            recs.append({"v": 1, "t": "unlock", "p": "p1", "seq": seq, "ts": t0 + 5_000_000, "te": t0 + 5_001_000, "file_no": 1, "db_no": 1, "conn_no": 1, "lvl_to": "NONE", "lvl_before": "RESERVED", "rc": 0, "ctx": "N"}); seq += 1
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": t0 + 6_000_000, "te": t0 + 6_001_000, "file_no": 2, "db_no": 1, "conn_no": 2, "lvl_req": "RESERVED", "lvl_before": "NONE", "rc": 0, "ok": True, "ctx": "N"}); seq += 1
            _write_jsonl(p, recs)

            rep = analyze_run(p, config=AnalyzerConfig(min_wait_ms=50.0))
            warnings = [f for f in rep.findings if f.severity in ("warning", "critical")]
            self.assertEqual(warnings, [])
            self.assertEqual(rep.findings[0].classification, "transient_contention")
            self.assertEqual(rep.findings[0].severity, "info")

        # Confidence monotonicity
        c_base = _compute_confidence(0.80, limits=[])
        c_blind = _compute_confidence(0.80, limits=["blind_window"])
        c_multi = _compute_confidence(0.80, limits=["multi_stmt_ctx"])
        c_bonus = _compute_confidence(0.80, limits=[], wal_peek_corroborates=True, app_error_matches=True)
        self.assertLess(c_blind.score, c_base.score)
        self.assertLess(c_multi.score, c_base.score)
        self.assertGreater(c_bonus.score, c_base.score)


if __name__ == "__main__":
    unittest.main()
