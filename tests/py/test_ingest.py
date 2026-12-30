"""Tests for ingest.py, merge.py, config.py, and recover.py (T2-05, T1-06)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from lockscope.config import AnalyzerConfig
from lockscope.ingest import IngestError, ingest_traces, validate_trace_file
from lockscope.merge import MergeError, cap_certainty, interval_certainty, merge_traces
from lockscope.model import Interval
from lockscope.recover import (
    pack_ring_cell,
    pack_ring_header,
    recover_ring_file,
    recover_run_dir,
)

ROOT = Path(__file__).resolve().parents[2]
GOLDEN_DIR = ROOT / "tests" / "fixtures" / "golden"


def _write_jsonl(path: Path, records: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records),
        encoding="utf-8",
    )


def _proc_start(
    proc_id: str,
    *,
    boot_id: str = "boot-1",
    pid: int = 100,
    start_ticks: int = 1000,
    mono_ns: int = 1_000_000_000,
    real_ns: int = 1_700_000_000_000_000_000,
) -> dict:
    return {
        "v": 1,
        "t": "proc_start",
        "p": proc_id,
        "seq": 0,
        "ts": mono_ns,
        "te": mono_ns,
        "tid": pid,
        "boot_id": boot_id,
        "pid": pid,
        "ppid": 1,
        "start_ticks": start_ticks,
        "mono_ns": mono_ns,
        "real_ns": real_ns,
        "ver": "0.1.0",
        "sqlite_ver": "3.55.0",
        "base_vfs": "unix",
        "mode": "record",
    }


class TestIngestAndMerge(unittest.TestCase):
    def test_validate_and_ingest_golden_fixtures(self) -> None:
        for path in sorted(GOLDEN_DIR.glob("*.jsonl")):
            errs = validate_trace_file(path)
            self.assertEqual(errs, [], f"{path.name}: {errs}")
            bundle = ingest_traces(path)
            self.assertEqual(len(bundle.processes), 1)
            self.assertEqual(bundle.integrity.dropped, 0)
            self.assertEqual(bundle.integrity.blind_windows, [])
            merged = merge_traces(bundle)
            self.assertGreater(len(merged.events), 10)

    def test_seq_gap_and_drop_report_create_blind_windows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "proc-aaa111222333.jsonl"
            recs = [
                _proc_start("aaa111222333", mono_ns=1000),
                {"v": 1, "t": "sleep", "p": "aaa111222333", "seq": 1, "ts": 1100, "te": 1200, "us": 100},
                # seq 2, 3, 4 missing!
                {
                    "v": 1,
                    "t": "drop_report",
                    "p": "aaa111222333",
                    "seq": 5,
                    "ts": 2000,
                    "te": 2000,
                    "first_seq": 2,
                    "last_seq": 4,
                    "counts": {"LOCK": 1, "CTX": 0, "INFO": 2},
                    "since_ns": 1200,
                },
                {"v": 1, "t": "sleep", "p": "aaa111222333", "seq": 6, "ts": 2100, "te": 2200, "us": 50},
            ]
            _write_jsonl(p, recs)
            bundle = ingest_traces(p)
            self.assertEqual(bundle.integrity.dropped, 3)
            self.assertEqual(len(bundle.integrity.gaps), 1)
            self.assertEqual(bundle.integrity.gaps[0]["missing_seqs"], 3)
            self.assertGreaterEqual(len(bundle.integrity.blind_windows), 1)
            bw = bundle.integrity.blind_windows[0]
            self.assertEqual((bw.start_ns, bw.end_ns), (1200, 2000))
            self.assertEqual(bundle.processes["aaa111222333"].ended, "crashed")

    def test_validation_rejects_bad_traces(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Missing proc_start
            p1 = Path(td) / "proc-no-start.jsonl"
            _write_jsonl(p1, [{"v": 1, "t": "sleep", "p": "abc", "seq": 1, "ts": 10, "te": 20, "us": 1}])
            self.assertTrue(validate_trace_file(p1))
            with self.assertRaises(IngestError):
                ingest_traces(p1)

            # Duplicate seq
            p2 = Path(td) / "proc-dup-seq.jsonl"
            _write_jsonl(p2, [
                _proc_start("abc123456789", mono_ns=100),
                {"v": 1, "t": "sleep", "p": "abc123456789", "seq": 1, "ts": 200, "te": 300, "us": 1},
                {"v": 1, "t": "sleep", "p": "abc123456789", "seq": 1, "ts": 400, "te": 500, "us": 1},
            ])
            self.assertTrue(validate_trace_file(p2))
            with self.assertRaises(IngestError):
                ingest_traces(p2)

            # Inconsistent proc_id
            p3 = Path(td) / "proc-mixed-p.jsonl"
            _write_jsonl(p3, [
                _proc_start("abc123456789", mono_ns=100),
                {"v": 1, "t": "sleep", "p": "deadbeef0000", "seq": 1, "ts": 200, "te": 300, "us": 1},
            ])
            self.assertTrue(validate_trace_file(p3))
            with self.assertRaises(IngestError):
                ingest_traces(p3)

            # Illegal shm_lock range
            p4 = Path(td) / "proc-bad-shm.jsonl"
            _write_jsonl(p4, [
                _proc_start("abc123456789", mono_ns=100),
                {
                    "v": 1, "t": "shm_lock", "p": "abc123456789", "seq": 1, "ts": 200, "te": 300,
                    "file_no": 1, "db_no": 1, "conn_no": 1, "off": 6, "n": 4,
                    "fl": ["LOCK", "EXCLUSIVE"], "rc": 0, "ok": True, "ctx": "N",
                    "shadow_shared": 0, "shadow_excl": 0,
                },
            ])
            self.assertTrue(validate_trace_file(p4))

    def test_orphan_ref_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "proc-orphan.jsonl"
            _write_jsonl(p, [
                _proc_start("111111111111", mono_ns=100),
                {
                    "v": 1, "t": "lock", "p": "111111111111", "seq": 1, "ts": 200, "te": 250,
                    "file_no": 99, "db_no": 1, "conn_no": 77, "lvl_req": "SHARED",
                    "lvl_before": "NONE", "rc": 0, "ok": True, "ctx": "N",
                },
            ])
            bundle = ingest_traces(p)
            self.assertIn("111111111111:1", bundle.orphan_refs)
            ev = bundle.proc_streams["111111111111"][1]
            self.assertTrue(ev.raw.get("_orphan_ref"))

    def test_pid_reuse_distinct_proc_ids(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "proc-aaaa00000001.jsonl"
            p2 = Path(td) / "proc-bbbb00000002.jsonl"
            _write_jsonl(p1, [_proc_start("aaaa00000001", pid=4242, start_ticks=1000, mono_ns=1000)])
            _write_jsonl(p2, [_proc_start("bbbb00000002", pid=4242, start_ticks=5000, mono_ns=5000)])
            bundle = ingest_traces(td)
            self.assertEqual(len(bundle.processes), 2)
            self.assertEqual(bundle.pid_registry[("boot-1", 4242, 1000)], "aaaa00000001")
            self.assertEqual(bundle.pid_registry[("boot-1", 4242, 5000)], "bbbb00000002")

    def test_mixed_boot_id_rejected_by_merge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _write_jsonl(Path(td) / "proc-a.jsonl", [_proc_start("aaaaaaaaaaaa", boot_id="boot-A")])
            _write_jsonl(Path(td) / "proc-b.jsonl", [_proc_start("bbbbbbbbbbbb", boot_id="boot-B")])
            bundle = ingest_traces(td)
            with self.assertRaises(MergeError):
                merge_traces(bundle)

    def test_clock_skew_warning_and_deterministic_kway_merge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Same boot_id, but real_ns - mono_ns differs by 200ms > 50ms tolerance
            _write_jsonl(Path(td) / "proc-b.jsonl", [
                _proc_start("bbbbbbbbbbbb", pid=2, start_ticks=20, mono_ns=1_000, real_ns=1_000_200_000_000),
                {"v": 1, "t": "sleep", "p": "bbbbbbbbbbbb", "seq": 1, "ts": 5_000, "te": 5_000, "us": 10},
                {"v": 1, "t": "sleep", "p": "bbbbbbbbbbbb", "seq": 2, "ts": 7_000, "te": 7_000, "us": 10},
            ])
            _write_jsonl(Path(td) / "proc-a.jsonl", [
                _proc_start("aaaaaaaaaaaa", pid=1, start_ticks=10, mono_ns=1_000, real_ns=1_000_000_000_000),
                {"v": 1, "t": "sleep", "p": "aaaaaaaaaaaa", "seq": 1, "ts": 5_000, "te": 5_000, "us": 10},
                {"v": 1, "t": "sleep", "p": "aaaaaaaaaaaa", "seq": 2, "ts": 6_000, "te": 6_000, "us": 10},
            ])
            bundle = ingest_traces(td)
            merged = merge_traces(bundle, AnalyzerConfig(clock_skew_tol_ms=50.0))
            self.assertEqual(len(merged.warnings), 1)
            # At ts=1000 and ts=5000, proc "aaaaaaaaaaaa" must sort before "bbbbbbbbbbbb"
            refs = [e.ref for e in merged.events]
            self.assertEqual(
                refs,
                [
                    "aaaaaaaaaaaa:0",
                    "bbbbbbbbbbbb:0",
                    "aaaaaaaaaaaa:1",
                    "bbbbbbbbbbbb:1",
                    "aaaaaaaaaaaa:2",
                    "bbbbbbbbbbbb:2",
                ],
            )

    def test_interval_certainty_helpers(self) -> None:
        hold_since = Interval(100, 120)
        hold_end = Interval(300, 320)
        self.assertEqual(interval_certainty(Interval(150, 200), hold_since, hold_end), "exact")
        self.assertEqual(interval_certainty(Interval(110, 150), hold_since, hold_end), "probable")
        self.assertEqual(interval_certainty(Interval(105, 115), hold_since, hold_end), "possible")
        self.assertEqual(interval_certainty(Interval(305, 315), hold_since, hold_end), "possible")
        self.assertIsNone(interval_certainty(Interval(321, 350), hold_since, hold_end))
        self.assertIsNone(interval_certainty(Interval(50, 99), hold_since, hold_end))
        self.assertEqual(cap_certainty("exact", "possible"), "possible")
        self.assertEqual(cap_certainty("possible", "probable"), "possible")

    def test_recover_ring_and_ingest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            proc_id = "cafe12345678"
            # Main JSONL has proc_start + seq 1 (flushed_upto = 2)
            _write_jsonl(tdir / f"proc-{proc_id}.jsonl", [
                _proc_start(proc_id, mono_ns=1000),
                {"v": 1, "t": "sleep", "p": proc_id, "seq": 1, "ts": 1100, "te": 1100, "us": 100},
            ])
            # Ring has 4 cells: cell 0 & 1 already flushed (turn 1, 2), cell 2 & 3 unflushed (turn 3, 4)
            hdr = pack_ring_header(
                cell_count=4,
                flushed_upto=2,
                enq_ticket=4,
                proc_id=proc_id,
                boot_id="boot-1",
            )
            c0 = pack_ring_cell(turn=1, seq=0, t_start_ns=1000, t_end_ns=1000, ev_type=27, a0=10)
            c1 = pack_ring_cell(turn=2, seq=1, t_start_ns=1100, t_end_ns=1100, ev_type=27, a0=100)
            c2 = pack_ring_cell(
                turn=3, seq=2, t_start_ns=1200, t_end_ns=1300, ev_type=20,
                rc=5, tid=100, conn_no=1, file_no=1, db_no=1,
                lvl_req=2, lvl_before=1, ctx_level=2,
            )
            c3 = pack_ring_cell(turn=4, seq=3, t_start_ns=1400, t_end_ns=1400, ev_type=27, conn_no=1, a0=500)
            ring_path = tdir / f"proc-{proc_id}.ring"
            ring_path.write_bytes(hdr + c0 + c1 + c2 + c3)

            res = recover_run_dir(tdir)
            self.assertEqual(len(res), 1)
            rec_path, count = res[0]
            self.assertEqual(count, 2)
            self.assertTrue(rec_path.name.endswith(".recovered.jsonl"))

            bundle = ingest_traces(tdir)
            self.assertEqual(bundle.processes[proc_id].ended, "recovered")
            seqs = [e.seq for e in bundle.proc_streams[proc_id]]
            self.assertEqual(seqs, [0, 1, 2, 3])
            self.assertTrue(bundle.proc_streams[proc_id][2].raw.get("recovered"))


if __name__ == "__main__":
    unittest.main()
