"""Regression tests for analyzer limitation remediations and cross-platform OS lock adapters."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from lockscope.classify import analyze_run
from lockscope.cli import main as cli_main
from lockscope.config import AnalyzerConfig
from lockscope.ingest import ingest_traces
from lockscope.merge import merge_traces
from lockscope.oslocks import (
    PENDING_BYTE,
    RESERVED_BYTE,
    SHM_BASE,
    _DARWIN_F_RDLCK,
    _DARWIN_F_UNLCK,
    _DARWIN_F_WRLCK,
    _darwin_pack_flock,
    _darwin_unpack_flock,
    get_os_lock_capability,
    probe_macos_fcntl_locks,
    sample_windows_locks,
)
from lockscope.report import format_missing_text, report_to_dict
from lockscope.sampler import sample_db_locks


def _write_jsonl(path: Path, records: list[dict]) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")


def _proc_start(
    proc_id: str,
    *,
    pid: int = 100,
    start_ticks: int = 10,
    mono_ns: int = 1_000_000,
    real_ns: int = 1_000_000_000,
    pidns: str = "pid:[4026531836]",
) -> dict:
    return {
        "v": 1,
        "t": "proc_start",
        "p": proc_id,
        "seq": 0,
        "ts": mono_ns,
        "te": mono_ns,
        "boot_id": "boot-rem",
        "pid": pid,
        "start_ticks": start_ticks,
        "pidns": pidns,
        "mono_ns": mono_ns,
        "real_ns": real_ns,
        "ver": "0.1.0",
        "sqlite_ver": "3.45.0",
        "base_vfs": "unix",
        "mode": "record",
    }


class TestAnalyzerRemediations(unittest.TestCase):
    def test_pid_namespace_mismatch_and_time_ns_drift_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _write_jsonl(Path(td) / "proc-a.jsonl", [
                _proc_start("aaaaaaaaaaaa", pid=10, mono_ns=1_000_000, real_ns=1_000_000_000, pidns="pid:[1001]"),
            ])
            _write_jsonl(Path(td) / "proc-b.jsonl", [
                _proc_start("bbbbbbbbbbbb", pid=20, mono_ns=1_000_000, real_ns=1_250_000_000, pidns="pid:[2002]"),
            ])
            bundle = ingest_traces(td)
            merged = merge_traces(bundle, AnalyzerConfig(clock_skew_tol_ms=50.0))
            self.assertTrue(any("pid_namespace_mismatch" in w for w in merged.warnings))
            self.assertTrue(any("time_namespace_or_clock_drift" in w for w in merged.warnings))
            self.assertTrue(any("pid_namespace_mismatch" in w for w in bundle.integrity.warnings))
            self.assertTrue(any("time_namespace_or_clock_drift" in w for w in bundle.integrity.warnings))

            report = analyze_run(td)
            rdict = report_to_dict(report)
            obs = rdict["integrity"]["observability"]
            self.assertTrue(obs["ns_mismatch"])
            self.assertTrue(obs["time_ns_drift"])

            missing_txt = format_missing_text(report)
            self.assertIn("PID Namespace Mismatch", missing_txt)
            self.assertIn("Time Namespace / Clock Drift", missing_txt)

    def test_shared_cache_ambiguity_surfaced_in_report_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _write_jsonl(Path(td) / "proc-sc.jsonl", [
                _proc_start("sc0000000001"),
                {"v": 1, "t": "db_open", "p": "sc0000000001", "seq": 1, "ts": 1_001_000, "te": 1_001_000, "db_no": 1, "db_id": "8:1:555", "path": "/tmp/sc.db", "dev": 1, "ino": 555},
                {"v": 1, "t": "file_open", "p": "sc0000000001", "seq": 2, "ts": 1_002_000, "te": 1_002_000, "file_no": 1, "db_no": 1, "role": "main_db", "flags": 2, "rc": 0},
                {"v": 1, "t": "conn_open", "p": "sc0000000001", "seq": 3, "ts": 1_003_000, "te": 1_003_000, "conn_no": 1, "tid_open": 1},
                {"v": 1, "t": "conn_open", "p": "sc0000000001", "seq": 4, "ts": 1_004_000, "te": 1_004_000, "conn_no": 2, "tid_open": 2},
                {"v": 1, "t": "conn_bind", "p": "sc0000000001", "seq": 5, "ts": 1_005_000, "te": 1_005_000, "conn_no": 1, "file_no": 1, "db_no": 1, "via": "open"},
                {"v": 1, "t": "conn_bind", "p": "sc0000000001", "seq": 6, "ts": 1_006_000, "te": 1_006_000, "conn_no": 2, "file_no": 1, "db_no": 1, "via": "open", "shared_cache": True},
                {
                    "v": 1, "t": "lock", "p": "sc0000000001", "seq": 7, "ts": 1_007_000, "te": 1_007_500,
                    "file_no": 1, "db_no": 1, "conn_no": 2, "conn_ambiguous": True,
                    "lvl_req": "SHARED", "lvl_before": "NONE", "rc": 0, "ok": True, "ctx": "N",
                },
                {"v": 1, "t": "proc_end", "p": "sc0000000001", "seq": 8, "ts": 1_010_000, "te": 1_010_000, "reason": "exit", "events_emitted": 9, "events_dropped": 0},
            ])
            report = analyze_run(td)
            obs = report_to_dict(report)["integrity"]["observability"]
            self.assertEqual(len(obs["ambiguous_connections"]), 1)
            self.assertEqual(obs["ambiguous_connections"][0]["candidate_conns"], [1, 2])
            self.assertEqual(obs["ambiguous_event_count"], 1)

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = cli_main(["missing", td])
            self.assertEqual(rc, 0)
            self.assertIn("Ambiguous Shared-Cache Connections", buf.getvalue())
            self.assertIn("[1, 2]", buf.getvalue())

    def test_wal_exclusive_no_shm_and_trace_v2_replaced_surfaced(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _write_jsonl(Path(td) / "proc-walex.jsonl", [
                _proc_start("we0000000001"),
                {"v": 1, "t": "db_open", "p": "we0000000001", "seq": 1, "ts": 1_001_000, "te": 1_001_000, "db_no": 1, "db_id": "8:1:777", "path": "/tmp/we.db", "dev": 1, "ino": 777},
                {"v": 1, "t": "file_open", "p": "we0000000001", "seq": 2, "ts": 1_002_000, "te": 1_002_000, "file_no": 1, "db_no": 1, "role": "main_db", "flags": 2, "rc": 0},
                {"v": 1, "t": "conn_open", "p": "we0000000001", "seq": 3, "ts": 1_003_000, "te": 1_003_000, "conn_no": 1, "tid_open": 1},
                {"v": 1, "t": "conn_bind", "p": "we0000000001", "seq": 4, "ts": 1_004_000, "te": 1_004_000, "conn_no": 1, "file_no": 1, "db_no": 1, "via": "open"},
                {"v": 1, "t": "pragma", "p": "we0000000001", "seq": 5, "ts": 1_005_000, "te": 1_005_000, "file_no": 1, "conn_no": 1, "name": "journal_mode", "arg": "wal", "rc": 0},
                {"v": 1, "t": "pragma", "p": "we0000000001", "seq": 6, "ts": 1_006_000, "te": 1_006_000, "file_no": 1, "conn_no": 1, "name": "locking_mode", "arg": "exclusive", "rc": 0},
                {"v": 1, "t": "app_note", "p": "we0000000001", "seq": 7, "ts": 1_007_000, "te": 1_007_000, "conn_no": 1, "text": "trace_v2_replaced_suspected"},
                {"v": 1, "t": "proc_end", "p": "we0000000001", "seq": 8, "ts": 1_010_000, "te": 1_010_000, "reason": "exit", "events_emitted": 9, "events_dropped": 0},
            ])
            report = analyze_run(td)
            obs = report_to_dict(report)["integrity"]["observability"]
            self.assertEqual(obs["wal_exclusive_no_shm"], ["8:1:777"])
            self.assertTrue(obs["trace_v2_replaced"])
            self.assertEqual(obs["trace_v2_replaced_events"], ["we0000000001:7"])

            missing_txt = format_missing_text(report)
            self.assertIn("WAL Exclusive Locking Mode", missing_txt)
            self.assertIn("SQLite trace_v2 Replaced Suspected", missing_txt)

    def test_cross_platform_os_lock_capabilities_and_adapters(self) -> None:
        lin = get_os_lock_capability("linux")
        self.assertTrue(lin["supported"])
        self.assertEqual(lin["granularity"], "full_proc_locks")
        self.assertEqual(lin["limits"], [])

        mac = get_os_lock_capability("darwin")
        self.assertTrue(mac["supported"])
        self.assertEqual(mac["granularity"], "f_getlk_single_holder")
        self.assertTrue(any("macos_f_getlk_single_holder_only" in lim for lim in mac["limits"]))

        win = get_os_lock_capability("win32")
        self.assertFalse(win["supported"])
        self.assertEqual(win["granularity"], "none")
        self.assertTrue(any("windows_no_proc_locks_api" in lim for lim in win["limits"]))

        with tempfile.TemporaryDirectory() as td:
            db_file = Path(td) / "cross.db"
            shm_file = Path(td) / "cross.db-shm"
            db_file.write_bytes(b"SQLite format 3\x00" + b"\x00" * 4080)
            shm_file.write_bytes(b"\x00" * 4096)

            # Windows adapter returns empty locks with explicit gap
            win_locks, win_gaps = sample_windows_locks(db_file)
            self.assertEqual(win_locks, [])
            self.assertTrue(any("windows_no_proc_locks_api" in g for g in win_gaps))

            win_snap = sample_db_locks(db_file, platform_name="win32")
            self.assertEqual(win_snap["locks"], [])
            self.assertTrue(any("windows_no_proc_locks_api" in g for g in win_snap["gaps"]))

            # macOS F_GETLK adapter decodes RESERVED on DB and WAL_WRITE on -shm + explicit gap
            def fake_fcntl(_fd: int, _cmd: int, buf: bytes) -> bytes:
                _ltype, whence, start, length, _pid = _darwin_unpack_flock(buf)
                if start == RESERVED_BYTE:
                    return _darwin_pack_flock(_DARWIN_F_WRLCK, whence, RESERVED_BYTE, 1, 4321)
                if start == SHM_BASE:
                    return _darwin_pack_flock(_DARWIN_F_WRLCK, whence, SHM_BASE, 1, 4321)
                if start == PENDING_BYTE:
                    return _darwin_pack_flock(_DARWIN_F_RDLCK, whence, PENDING_BYTE, 1, 5555)
                return _darwin_pack_flock(_DARWIN_F_UNLCK, whence, start, length, 0)

            def fake_ps(pid: int) -> tuple[dict, list[str]]:
                return {"pid": pid, "ppid": 1, "comm": f"proc{pid}", "cmdline": f"/usr/bin/proc{pid} --run"}, []

            mac_locks, mac_gaps = probe_macos_fcntl_locks(db_file, fcntl_fn=fake_fcntl, ps_fn=fake_ps)
            self.assertIn("macos_f_getlk_single_holder_only", mac_gaps)
            decoded = {(r["file"], r["decoded"], r["pid"], r["comm"]) for r in mac_locks}
            self.assertIn(("db", "RESERVED", 4321, "proc4321"), decoded)
            self.assertIn(("shm", "WAL_WRITE", 4321, "proc4321"), decoded)


if __name__ == "__main__":
    unittest.main()
