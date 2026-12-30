"""Trace simulator and golden fixture generator for LockScope (T0-03)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def make_proc_id(boot_id: str, pid: int, start_ticks: int) -> str:
    raw = f"{boot_id}|{pid}|{start_ticks}".encode()
    return hashlib.sha1(raw).hexdigest()[:12]


class TraceBuilder:
    def __init__(self, boot_id: str, pid: int, start_ticks: int, exe: str = "/usr/bin/python3", base_ns: int = 1_000_000_000_000) -> None:
        self.boot_id = boot_id
        self.pid = pid
        self.start_ticks = start_ticks
        self.proc_id = make_proc_id(boot_id, pid, start_ticks)
        self.seq = 0
        self.now = base_ns
        self.records: list[dict[str, Any]] = []
        self.emit(
            "proc_start",
            tid=pid,
            boot_id=boot_id,
            pid=pid,
            ppid=1,
            start_ticks=start_ticks,
            pidns="pid:[4026531836]",
            exe=exe,
            argv0="sim.py",
            mono_ns=self.now,
            real_ns=1_798_550_000_000_000_000,
            ver="0.1.0",
            sqlite_ver="3.55.0",
            base_vfs="unix",
            features=["trace_v2", "txn_state", "wal_peek", "ring_file"],
            ring_cells=16384,
            flush_ms=5,
            mode="record",
            notes=[],
        )

    def advance(self, ns: int) -> None:
        self.now += ns

    def emit(self, t: str, call_dur_ns: int = 0, tid: int | None = None, **fields: Any) -> dict[str, Any]:
        ts = self.now
        te = ts + call_dur_ns
        self.now = te + 100
        rec: dict[str, Any] = {
            "v": 1,
            "t": t,
            "p": self.proc_id,
            "seq": self.seq,
            "ts": ts,
            "te": te,
            "tid": tid if tid is not None else self.pid,
        }
        rec.update(fields)
        self.seq += 1
        self.records.append(rec)
        return rec

    def finish(self, dropped: int = 0) -> list[dict[str, Any]]:
        self.emit(
            "proc_end",
            reason="exit",
            events_emitted=self.seq,
            events_dropped=dropped,
            dropped_by_class={"LOCK": 0, "CTX": 0, "INFO": dropped},
            flushes=1,
            max_ring_fill=min(self.seq, 16384),
        )
        return self.records


def build_all_types_trace() -> list[dict[str, Any]]:
    tb = TraceBuilder("boot-golden-1", 1001, 50000)
    tb.emit("db_open", db_no=1, db_id="259:2:9001", path="/tmp/test.db", dev=66306, ino=9001)
    tb.emit("file_open", call_dur_ns=5000, file_no=1, db_no=1, role="main_db", path="/tmp/test.db", flags=6, rc=0)
    tb.emit("conn_open", conn_no=1, tid_open=1001, sqlite_handle="0x55aa0010")
    tb.emit("conn_bind", conn_no=1, file_no=1, db_no=1, via="file_pointer")
    tb.emit("conn_tag", conn_no=1, tag="worker-A")
    tb.emit("pragma", file_no=1, conn_no=1, name="journal_mode", arg="wal", rc=0)
    tb.emit("sql_def", sql_id="a1b2c3d4e5f60708", len=28, truncated=False, text="INSERT INTO t VALUES (1, ?)")
    tb.emit("stmt_start", conn_no=1, stmt_no=1, sql_id="a1b2c3d4e5f60708", autocommit=False, txn="NONE", active_after=1)
    tb.emit("txn", conn_no=1, **{"from": "NONE", "to": "WRITE"})
    tb.emit("lock", call_dur_ns=800, file_no=1, db_no=1, conn_no=1, lvl_req="SHARED", lvl_before="NONE", rc=0, ok=True, ctx="S", stmt_no=1, active=1, txn="WRITE", sql_id="a1b2c3d4e5f60708")
    tb.emit("lock", call_dur_ns=900, file_no=1, db_no=1, conn_no=1, lvl_req="RESERVED", lvl_before="SHARED", rc=0, ok=True, ctx="S", stmt_no=1, active=1, txn="WRITE", sql_id="a1b2c3d4e5f60708")
    tb.emit("chkres", file_no=1, db_no=1, conn_no=1, held=True, rc=0)
    tb.emit("shm_map", file_no=1, region=0, sz=32768, extend=1, rc=0)
    tb.emit("shm_lock", call_dur_ns=400, file_no=1, db_no=1, conn_no=1, off=0, n=1, fl=["LOCK", "EXCLUSIVE"], rc=0, ok=True, ctx="S", stmt_no=1, active=1, txn="WRITE", shadow_shared=0, shadow_excl=0)
    tb.emit("wal_peek", file_no=1, conn_no=1, mx_frame=12, n_backfill=5, n_backfill_attempted=5, read_marks=[0, 5, 12, 0, 0], i_change=3, torn=False)
    tb.emit("shm_lock", call_dur_ns=300, file_no=1, db_no=1, conn_no=1, off=0, n=1, fl=["UNLOCK", "EXCLUSIVE"], rc=0, ok=True, ctx="S", stmt_no=1, active=1, txn="WRITE", shadow_shared=0, shadow_excl=1)
    tb.emit("shm_unmap", file_no=1, delete=0, rc=0)
    tb.emit("sync", call_dur_ns=20000, file_no=1, role="main_db", flags=2, rc=0)
    tb.emit("sleep", conn_no=1, file_no=1, us=2000)
    tb.emit("unlock", call_dur_ns=500, file_no=1, db_no=1, conn_no=1, lvl_to="SHARED", lvl_before="RESERVED", rc=0, ctx="S", stmt_no=1, active=1, txn="WRITE")
    tb.emit("unlock", call_dur_ns=400, file_no=1, db_no=1, conn_no=1, lvl_to="NONE", lvl_before="SHARED", rc=0, ctx="S", stmt_no=1, active=1, txn="NONE")
    tb.emit("delete", path="/tmp/test.db-journal", role="journal", sync_dir=1, rc=0)
    tb.emit("stmt_end", conn_no=1, stmt_no=1, dur_ns=50000, txn="NONE", active_after=0)
    tb.emit("app_error", conn_no=1, rc=5, rcx=517, msg="database is locked")
    tb.emit("conn_close", conn_no=1, open_ns=1_000_000_000_000, stmts_total=1)
    tb.emit("file_close", file_no=1, db_no=1, role="main_db", rc=0, implicit_release={"lvl": "NONE", "shm_shared": 0, "shm_excl": 0})
    return tb.finish()


def build_two_writers_rollback() -> list[dict[str, Any]]:
    """Same-process two connections, conn 1 holds RESERVED for 1200ms while conn 2 retries."""
    tb = TraceBuilder("boot-golden-1", 2001, 60000, base_ns=2_000_000_000_000)
    tb.emit("db_open", db_no=1, db_id="259:2:9002", path="/tmp/two.db", dev=66306, ino=9002)
    for c in (1, 2):
        tb.emit("file_open", file_no=c, db_no=1, role="main_db", path="/tmp/two.db", flags=6, rc=0)
        tb.emit("conn_open", conn_no=c, tid_open=2000 + c)
        tb.emit("conn_bind", conn_no=c, file_no=c, db_no=1, via="file_pointer")
        tb.emit("conn_tag", conn_no=c, tag=f"conn-{c}")
    tb.emit("sql_def", sql_id="1111111111111111", len=22, truncated=False, text="INSERT INTO t VALUES(1)")
    # Conn 1 acquires SHARED -> RESERVED
    tb.emit("stmt_start", conn_no=1, stmt_no=1, sql_id="1111111111111111", autocommit=False, txn="NONE", active_after=1, tid=2001)
    tb.emit("txn", conn_no=1, **{"from": "NONE", "to": "WRITE"}, tid=2001)
    tb.emit("lock", call_dur_ns=500, file_no=1, db_no=1, conn_no=1, lvl_req="SHARED", lvl_before="NONE", rc=0, ok=True, ctx="S", stmt_no=1, active=1, txn="WRITE", tid=2001)
    tb.emit("lock", call_dur_ns=500, file_no=1, db_no=1, conn_no=1, lvl_req="RESERVED", lvl_before="SHARED", rc=0, ok=True, ctx="S", stmt_no=1, active=1, txn="WRITE", tid=2001)
    # Conn 2 gets SHARED, fails RESERVED 3 times over 1.2s
    tb.advance(50_000_000)
    tb.emit("stmt_start", conn_no=2, stmt_no=2, sql_id="1111111111111111", autocommit=False, txn="NONE", active_after=1, tid=2002)
    tb.emit("lock", call_dur_ns=400, file_no=2, db_no=1, conn_no=2, lvl_req="SHARED", lvl_before="NONE", rc=0, ok=True, ctx="S", stmt_no=2, active=1, txn="READ", tid=2002)
    for _ in range(3):
        tb.emit("lock", call_dur_ns=400, file_no=2, db_no=1, conn_no=2, lvl_req="RESERVED", lvl_before="SHARED", rc=5, ok=False, ctx="S", stmt_no=2, active=1, txn="READ", tid=2002)
        tb.emit("sleep", conn_no=2, file_no=2, us=400_000, tid=2002)
        tb.advance(400_000_000)
    # Conn 1 commits & unlocks
    tb.emit("unlock", call_dur_ns=400, file_no=1, db_no=1, conn_no=1, lvl_to="SHARED", lvl_before="RESERVED", rc=0, ctx="S", stmt_no=1, active=1, txn="WRITE", tid=2001)
    tb.emit("unlock", call_dur_ns=400, file_no=1, db_no=1, conn_no=1, lvl_to="NONE", lvl_before="SHARED", rc=0, ctx="S", stmt_no=1, active=1, txn="NONE", tid=2001)
    tb.emit("stmt_end", conn_no=1, stmt_no=1, dur_ns=1_250_000_000, txn="NONE", active_after=0, tid=2001)
    # Conn 2 succeeds
    tb.advance(5_000_000)
    tb.emit("lock", call_dur_ns=400, file_no=2, db_no=1, conn_no=2, lvl_req="RESERVED", lvl_before="SHARED", rc=0, ok=True, ctx="S", stmt_no=2, active=1, txn="WRITE", tid=2002)
    tb.emit("unlock", call_dur_ns=300, file_no=2, db_no=1, conn_no=2, lvl_to="NONE", lvl_before="RESERVED", rc=0, ctx="S", stmt_no=2, active=1, txn="NONE", tid=2002)
    tb.emit("stmt_end", conn_no=2, stmt_no=2, dur_ns=1_210_000_000, txn="NONE", active_after=0, tid=2002)
    return tb.finish()


def build_wal_ckpt_starvation() -> list[dict[str, Any]]:
    """Conn 1 holds WAL READ1 for 3s; Conn 2 checkpointer holds CKPT and fails EXCLUSIVE on READ1."""
    tb = TraceBuilder("boot-golden-1", 3001, 70000, base_ns=3_000_000_000_000)
    tb.emit("db_open", db_no=1, db_id="259:2:9003", path="/tmp/wal.db", dev=66306, ino=9003)
    for c, tag in ((1, "old-reader"), (2, "checkpointer")):
        tb.emit("file_open", file_no=c, db_no=1, role="main_db", path="/tmp/wal.db", flags=6, rc=0)
        tb.emit("conn_open", conn_no=c, tid_open=3000 + c)
        tb.emit("conn_bind", conn_no=c, file_no=c, db_no=1, via="file_pointer")
        tb.emit("conn_tag", conn_no=c, tag=tag)
    tb.emit("shm_lock", call_dur_ns=300, file_no=1, db_no=1, conn_no=1, off=4, n=1, fl=["LOCK", "SHARED"], rc=0, ok=True, ctx="S", active=1, txn="READ", shadow_shared=0, shadow_excl=0, tid=3001)
    tb.advance(2_500_000_000)
    tb.emit("shm_lock", call_dur_ns=300, file_no=2, db_no=1, conn_no=2, off=1, n=1, fl=["LOCK", "EXCLUSIVE"], rc=0, ok=True, ctx="S", active=1, txn="NONE", shadow_shared=0, shadow_excl=0, tid=3002)
    tb.emit("wal_peek", file_no=2, conn_no=2, mx_frame=300, n_backfill=10, n_backfill_attempted=10, read_marks=[0, 10, 0, 0, 0], i_change=20, torn=False, tid=3002)
    tb.emit("shm_lock", call_dur_ns=300, file_no=2, db_no=1, conn_no=2, off=4, n=1, fl=["LOCK", "EXCLUSIVE"], rc=5, ok=False, ctx="S", active=1, txn="NONE", shadow_shared=0, shadow_excl=2, tid=3002)
    tb.emit("sleep", conn_no=2, file_no=2, us=500_000, tid=3002)
    tb.advance(500_000_000)
    tb.emit("shm_lock", call_dur_ns=300, file_no=1, db_no=1, conn_no=1, off=4, n=1, fl=["UNLOCK", "SHARED"], rc=0, ok=True, ctx="S", active=0, txn="NONE", shadow_shared=16, shadow_excl=0, tid=3001)
    tb.advance(5_000_000)
    tb.emit("shm_lock", call_dur_ns=300, file_no=2, db_no=1, conn_no=2, off=4, n=1, fl=["LOCK", "EXCLUSIVE"], rc=0, ok=True, ctx="S", active=1, txn="NONE", shadow_shared=0, shadow_excl=2, tid=3002)
    tb.emit("shm_lock", call_dur_ns=300, file_no=2, db_no=1, conn_no=2, off=4, n=1, fl=["UNLOCK", "EXCLUSIVE"], rc=0, ok=True, ctx="S", active=1, txn="NONE", shadow_shared=0, shadow_excl=18, tid=3002)
    tb.emit("shm_lock", call_dur_ns=300, file_no=2, db_no=1, conn_no=2, off=1, n=1, fl=["UNLOCK", "EXCLUSIVE"], rc=0, ok=True, ctx="S", active=0, txn="NONE", shadow_shared=0, shadow_excl=2, tid=3002)
    return tb.finish()


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")


def generate_golden(out_dir: Path) -> None:
    write_jsonl(out_dir / "all_types.jsonl", build_all_types_trace())
    write_jsonl(out_dir / "two_writers_rollback.jsonl", build_two_writers_rollback())
    write_jsonl(out_dir / "wal_ckpt_starvation.jsonl", build_wal_ckpt_starvation())


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    generate_golden(root / "golden")
    print(f"Generated golden fixtures in {root / 'golden'}")
