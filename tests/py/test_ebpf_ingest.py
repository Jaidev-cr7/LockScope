"""Fixture-based tests for eBPF normalization (`ebpf/collect.py`) and analyzer ingestion (T4-EBPF-2)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
for p in (str(ROOT), str(ROOT / "analyzer")):
    if p not in sys.path:
        sys.path.insert(0, p)

from ebpf.collect import NormalizeStats, normalize_ebpf_stream
from lockscope.classify import analyze_run
from lockscope.ingest import validate_record_fields

EV_SCHEMA = json.loads(
    (ROOT / "schema" / "lockscope-event.schema.json").read_text(encoding="utf-8")
)

DB_ID = "8:1:9001"
BASE_TS = 10_000_000_000  # 10s monotonic


def _write_unexplained_victim_trace(trace_dir: Path) -> None:
    """Create a minimal valid proc-*.jsonl where worker-B has an unexplained 600ms wait."""
    p = "aabbccddeeff"
    records = [
        {
            "v": 1, "t": "proc_start", "p": p, "seq": 0, "ts": BASE_TS, "te": BASE_TS, "tid": 2001,
            "boot_id": "boot-ebpf-test", "pid": 2001, "ppid": 1, "start_ticks": 100,
            "exe": "/usr/bin/python3", "mono_ns": BASE_TS, "real_ns": 1798550000000000000,
            "ver": "0.1.0", "sqlite_ver": "3.55.0", "base_vfs": "unix", "mode": "record",
        },
        {
            "v": 1, "t": "db_open", "p": p, "seq": 1, "ts": BASE_TS + 1_000_000, "te": BASE_TS + 1_000_000,
            "tid": 2001, "db_no": 1, "db_id": DB_ID, "path": "/tmp/app.db", "dev": 2049, "ino": 9001,
        },
        {
            "v": 1, "t": "file_open", "p": p, "seq": 2, "ts": BASE_TS + 1_100_000, "te": BASE_TS + 1_200_000,
            "tid": 2001, "file_no": 1, "db_no": 1, "role": "main_db", "flags": 6, "rc": 0,
        },
        {
            "v": 1, "t": "conn_open", "p": p, "seq": 3, "ts": BASE_TS + 1_300_000, "te": BASE_TS + 1_300_000,
            "tid": 2001, "conn_no": 1, "tid_open": 2001,
        },
        {
            "v": 1, "t": "conn_bind", "p": p, "seq": 4, "ts": BASE_TS + 1_400_000, "te": BASE_TS + 1_400_000,
            "tid": 2001, "conn_no": 1, "file_no": 1, "db_no": 1, "via": "file_pointer",
        },
        {
            "v": 1, "t": "conn_tag", "p": p, "seq": 5, "ts": BASE_TS + 1_500_000, "te": BASE_TS + 1_500_000,
            "tid": 2001, "conn_no": 1, "tag": "victim-B",
        },
        # Victim acquires SHARED then fails RESERVED repeatedly for 600ms (no instrumented holder!)
        {
            "v": 1, "t": "lock", "p": p, "seq": 6, "ts": BASE_TS + 100_000_000, "te": BASE_TS + 100_100_000,
            "tid": 2001, "file_no": 1, "db_no": 1, "conn_no": 1,
            "lvl_req": "SHARED", "lvl_before": "NONE", "rc": 0, "ok": True, "ctx": "N",
        },
        {
            "v": 1, "t": "lock", "p": p, "seq": 7, "ts": BASE_TS + 101_000_000, "te": BASE_TS + 101_100_000,
            "tid": 2001, "file_no": 1, "db_no": 1, "conn_no": 1,
            "lvl_req": "RESERVED", "lvl_before": "SHARED", "rc": 5, "ok": False, "ctx": "N",
        },
        {
            "v": 1, "t": "sleep", "p": p, "seq": 8, "ts": BASE_TS + 101_200_000, "te": BASE_TS + 400_000_000,
            "tid": 2001, "conn_no": 1, "us": 298800,
        },
        {
            "v": 1, "t": "lock", "p": p, "seq": 9, "ts": BASE_TS + 401_000_000, "te": BASE_TS + 401_100_000,
            "tid": 2001, "file_no": 1, "db_no": 1, "conn_no": 1,
            "lvl_req": "RESERVED", "lvl_before": "SHARED", "rc": 5, "ok": False, "ctx": "N",
        },
        {
            "v": 1, "t": "sleep", "p": p, "seq": 10, "ts": BASE_TS + 401_200_000, "te": BASE_TS + 700_000_000,
            "tid": 2001, "conn_no": 1, "us": 298800,
        },
        {
            "v": 1, "t": "lock", "p": p, "seq": 11, "ts": BASE_TS + 701_000_000, "te": BASE_TS + 701_100_000,
            "tid": 2001, "file_no": 1, "db_no": 1, "conn_no": 1,
            "lvl_req": "RESERVED", "lvl_before": "SHARED", "rc": 0, "ok": True, "ctx": "N",
        },
        {
            "v": 1, "t": "unlock", "p": p, "seq": 12, "ts": BASE_TS + 710_000_000, "te": BASE_TS + 710_100_000,
            "tid": 2001, "file_no": 1, "db_no": 1, "conn_no": 1,
            "lvl_to": "NONE", "lvl_before": "RESERVED", "rc": 0, "ctx": "N",
        },
        {
            "v": 1, "t": "file_close", "p": p, "seq": 13, "ts": BASE_TS + 720_000_000, "te": BASE_TS + 720_100_000,
            "tid": 2001, "file_no": 1, "db_no": 1, "role": "main_db", "rc": 0,
        },
        {
            "v": 1, "t": "conn_close", "p": p, "seq": 14, "ts": BASE_TS + 721_000_000, "te": BASE_TS + 721_000_000,
            "tid": 2001, "conn_no": 1,
        },
        {
            "v": 1, "t": "proc_end", "p": p, "seq": 15, "ts": BASE_TS + 722_000_000, "te": BASE_TS + 722_000_000,
            "tid": 2001, "reason": "exit", "events_emitted": 16, "events_dropped": 0,
        },
    ]
    out = trace_dir / f"proc-{p}.jsonl"
    out.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")


class TestEbpfCollectAndIngest(unittest.TestCase):
    def test_normalize_raw_bpftrace_stream_and_schema(self) -> None:
        raw_lines = [
            "Attaching 3 probes...",  # bpftrace banner -> skipped
            "",
            "{malformed json line",  # partial line -> skipped
            json.dumps({
                "v": 1, "t": "os_fcntl", "seq": 0,
                "ts": BASE_TS + 95_000_000, "te": BASE_TS + 95_050_000,
                "src": "ebpf", "pid": 9999, "tid": 10042, "comm": "ext_backup",
                "db_id": DB_ID, "file": "db", "cmd": 6, "l_type": 1,
                "start": 0x40000001, "len": 1, "ret": 0,
            }),
            json.dumps({
                "v": 1, "t": "os_stop", "ts": BASE_TS + 200_000_000,
                "pid": 9999, "tid": 10042, "sig": 19,
            }),
            json.dumps({
                "v": 1, "t": "os_exit", "ts": BASE_TS + 800_000_000,
                "pid": 9999, "tid": 10042, "code": 0,
            }),
        ]
        stats = NormalizeStats()
        normalized = list(normalize_ebpf_stream(raw_lines, default_db_id=DB_ID, stats=stats))

        self.assertEqual(stats.lines_read, 6)
        self.assertEqual(stats.records_emitted, 3)
        self.assertEqual(stats.lines_skipped, 3)

        for rec in normalized:
            errs = validate_record_fields(rec)
            self.assertEqual(errs, [], f"schema validation failed: {errs}")
            for req in EV_SCHEMA["required"]:
                self.assertIn(req, rec)

        fcntl_rec = normalized[0]
        self.assertEqual(fcntl_rec["t"], "os_fcntl")
        self.assertEqual(fcntl_rec["cmd"], "F_SETLK")
        self.assertEqual(fcntl_rec["l_type"], "F_WRLCK")
        self.assertEqual(fcntl_rec["pid"], 9999)
        self.assertEqual(fcntl_rec["tid"], 10042)
        self.assertEqual(normalized[1]["t"], "os_stop")
        self.assertEqual(normalized[2]["t"], "os_exit")

    def test_analyze_run_with_ebpf_external_holder(self) -> None:
        raw_lines = [
            "Attaching 3 probes...",
            json.dumps({
                "v": 1, "t": "os_fcntl", "seq": 0,
                "ts": BASE_TS + 98_000_000, "te": BASE_TS + 98_050_000,
                "src": "ebpf", "pid": 9999, "tid": 10042, "comm": "ext_backup",
                "db_id": DB_ID, "file": "db", "cmd": 6, "l_type": 1,
                "start": 0x40000001, "len": 1, "ret": 0,
            }),
            json.dumps({
                "v": 1, "t": "os_stop", "ts": BASE_TS + 250_000_000,
                "pid": 9999, "tid": 10042, "sig": 19,
            }),
            json.dumps({
                "v": 1, "t": "os_exit", "ts": BASE_TS + 750_000_000,
                "pid": 9999, "tid": 10042, "code": 0,
            }),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            _write_unexplained_victim_trace(td)
            ebpf_recs = list(normalize_ebpf_stream(raw_lines, default_db_id=DB_ID))
            (td / "ebpf.jsonl").write_text(
                "\n".join(json.dumps(r) for r in ebpf_recs) + "\n", encoding="utf-8"
            )

            report = analyze_run(td)
            ext_findings = [f for f in report.findings if f.classification == "external_holder"]
            self.assertEqual(len(ext_findings), 1, f"findings={report.findings}")
            f = ext_findings[0]
            self.assertGreaterEqual(f.confidence.score, 0.40)
            self.assertFalse(
                any("no_os_evidence" in fac for fac in f.confidence.factors),
                f"unexpected no_os_evidence with eBPF match: {f.confidence.factors}",
            )
            self.assertTrue(
                any(ev.get("source") == "ebpf" and ev.get("pid") == 9999 for ev in report.os_evidence),
                f"expected eBPF os_evidence entry in {report.os_evidence}",
            )

            # Verify external_holder finding subject carries exact external PID + decoded lock
            blk = f.subjects.get("blocker", {})
            self.assertEqual(blk.get("kind"), "external_proc")
            self.assertEqual(blk.get("pid"), 9999)
            self.assertEqual(blk.get("comm"), "ext_backup")
            self.assertEqual(blk.get("decoded_lock"), "F_WRLCK")
            # Verify ingested eBPF os_events preserve exact TID and os_stop/os_exit
            ebpf_fcntl = [e for e in report.trace.os_events if e.t == "os_fcntl"]
            self.assertEqual(len(ebpf_fcntl), 1)
            self.assertEqual(ebpf_fcntl[0].tid, 10042)
            self.assertEqual(ebpf_fcntl[0].src, "ebpf")
            self.assertTrue(any(e.t == "os_stop" for e in report.trace.os_events))
            self.assertTrue(any(e.t == "os_exit" for e in report.trace.os_events))

    def test_analyze_run_without_matching_ebpf_holder_reports_uncertainty(self) -> None:
        # eBPF trace only sees a DIFFERENT db_id -> no matching OS evidence for our victim
        raw_lines = [
            json.dumps({
                "v": 1, "t": "os_fcntl", "seq": 0,
                "ts": BASE_TS + 98_000_000, "te": BASE_TS + 98_050_000,
                "src": "ebpf", "pid": 8888, "tid": 8889, "comm": "unrelated",
                "db_id": "8:1:12345", "file": "db", "cmd": 6, "l_type": 1,
                "start": 0x40000001, "len": 1, "ret": 0,
            }),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            _write_unexplained_victim_trace(td)
            ebpf_recs = list(normalize_ebpf_stream(raw_lines))
            (td / "ebpf.jsonl").write_text(
                "\n".join(json.dumps(r) for r in ebpf_recs) + "\n", encoding="utf-8"
            )

            report = analyze_run(td)
            ext_findings = [f for f in report.findings if f.classification == "external_holder"]
            self.assertEqual(len(ext_findings), 1)
            f = ext_findings[0]
            self.assertEqual(f.confidence.level, "low")
            self.assertTrue(
                any("no_os_evidence" in fac for fac in f.confidence.factors),
                f"expected no_os_evidence in {f.confidence.factors}",
            )


if __name__ == "__main__":
    unittest.main()
