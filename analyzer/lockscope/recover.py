"""Crash-recovery reader for binary `proc-*.ring` files (ARCHITECTURE.md §8, T1-06)."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import struct
from typing import Any, Optional

from lockscope.model import RollbackLevel, SCHEMA_VERSION

LOCKSCOPE_RING_MAGIC = 0x4C535231  # "LSR1"
RING_VERSION = 1
RING_HEADER_SIZE = 64
RING_CELL_SIZE = 256

# Header layout (64 bytes, little-endian, matches core/internal.h ls_ring_hdr):
#   uint32 magic, uint32 version, uint32 cell_count, uint32 cell_size,
#   uint64 flushed_upto, char proc_id[16],
#   uint64 boot_mono_ns, uint64 pid, uint64 reserved
HEADER_STRUCT = struct.Struct("<IIIIQ16sQQQ")
assert HEADER_STRUCT.size == RING_HEADER_SIZE

# Cell layout (256 bytes, little-endian, mirrors ls_cell + ls_event in include/lockscope.h):
#   uint64 turn
#   uint64 seq, uint64 t_start_ns, uint64 t_end_ns
#   uint16 type, uint16 flags, int32 rc
#   uint32 tid, uint32 conn_no, uint32 file_no, uint32 db_no
#   uint8 lvl_req, lvl_before, lvl_after, role, shm_off, shm_n, shm_flags, ctx_level
#   uint32 stmt_no, uint16 active_stmts, uint16 txn_state
#   uint64 a0, a1, a2, a3
#   char text[112]
#   char pad[40]
CELL_STRUCT = struct.Struct("<QQQQHHiIIII8BIHH4Q112s40x")
assert CELL_STRUCT.size == RING_CELL_SIZE

# Enum mappings matching include/lockscope.h
_EV_TYPE_NAMES: dict[int, str] = {
    1: "proc_start",
    2: "proc_end",
    3: "drop_report",
    4: "recorder_stats",
    5: "fork",
    10: "db_open",
    11: "file_open",
    12: "file_close",
    13: "conn_open",
    14: "conn_bind",
    15: "conn_tag",
    16: "conn_close",
    20: "lock",
    21: "unlock",
    22: "chkres",
    23: "shm_lock",
    24: "shm_map",
    25: "shm_unmap",
    26: "wal_peek",
    27: "sleep",
    28: "sync",
    29: "delete",
    30: "pragma",
    31: "fcntl_busyhandler",
    32: "file_stats",
    40: "sql_def",
    41: "stmt_start",
    42: "stmt_end",
    43: "txn",
    44: "app_error",
    45: "app_note",
}

_ROLE_NAMES: tuple[str, ...] = ("main_db", "wal", "journal", "super_journal", "temp", "other")
_CTX_NAMES: tuple[str, ...] = ("N", "M", "S", "E")
_TXN_NAMES: tuple[str, ...] = ("NONE", "READ", "WRITE", "unk")

# SQLite xShmLock flag bits
SQLITE_SHM_UNLOCK = 1
SQLITE_SHM_LOCK = 2
SQLITE_SHM_SHARED = 4
SQLITE_SHM_EXCLUSIVE = 8

# Event flag bits (include/lockscope.h)
LS_F_SQL_TRUNC = 1 << 0
LS_F_PROBE_HINT = 1 << 1
LS_F_WAL_TORN = 1 << 6
LS_F_AUTOCOMMIT = 1 << 7


class RingRecoverError(Exception):
    """Raised when a ring file header is corrupt or incompatible."""


@dataclass(slots=True)
class RingHeader:
    magic: int
    version: int
    cell_count: int
    cell_size: int
    flushed_upto: int
    proc_id: str
    boot_mono_ns: int = 0
    pid: int = 0


def _decode_cstr(raw: bytes) -> str:
    nul = raw.find(b"\x00")
    if nul >= 0:
        raw = raw[:nul]
    return raw.decode("utf-8", errors="replace")


def pack_ring_header(
    *,
    cell_count: int,
    flushed_upto: int,
    proc_id: str,
    boot_mono_ns: int = 0,
    pid: int = 0,
    enq_ticket: int = 0,
    boot_id: str = "",
    cell_size: int = RING_CELL_SIZE,
    version: int = RING_VERSION,
) -> bytes:
    """Serialize a 64-byte ring header matching core/internal.h."""
    _ = (enq_ticket, boot_id)
    return HEADER_STRUCT.pack(
        LOCKSCOPE_RING_MAGIC,
        version,
        cell_count,
        cell_size,
        flushed_upto,
        proc_id.encode("utf-8")[:16].ljust(16, b"\x00"),
        boot_mono_ns,
        pid,
        0,
    )


def pack_ring_cell(
    *,
    turn: int,
    seq: int,
    t_start_ns: int,
    t_end_ns: int,
    ev_type: int,
    flags: int = 0,
    rc: int = 0,
    tid: int = 0,
    conn_no: int = 0,
    file_no: int = 0,
    db_no: int = 0,
    lvl_req: int = 0,
    lvl_before: int = 0,
    lvl_after: int = 0,
    role: int = 0,
    shm_off: int = 0,
    shm_n: int = 0,
    shm_flags: int = 0,
    ctx_level: int = 0,
    stmt_no: int = 0,
    active_stmts: int = 0,
    txn_state: int = 0,
    a0: int = 0,
    a1: int = 0,
    a2: int = 0,
    a3: int = 0,
    text: str = "",
) -> bytes:
    """Serialize a 256-byte ls_cell matching include/lockscope.h."""
    text_bytes = text.encode("utf-8")[:111]
    text_padded = text_bytes + b"\x00" * (112 - len(text_bytes))
    return CELL_STRUCT.pack(
        turn,
        seq,
        t_start_ns,
        t_end_ns,
        ev_type,
        flags,
        rc,
        tid,
        conn_no,
        file_no,
        db_no,
        lvl_req,
        lvl_before,
        lvl_after,
        role,
        shm_off,
        shm_n,
        shm_flags,
        ctx_level,
        stmt_no,
        active_stmts,
        txn_state,
        a0,
        a1,
        a2,
        a3,
        text_padded,
    )


def _lvl_str(val: int) -> str:
    try:
        return RollbackLevel(val).name
    except ValueError:
        return "NONE"


def _shm_flags_list(mask: int) -> list[str]:
    out: list[str] = []
    if mask & SQLITE_SHM_LOCK:
        out.append("LOCK")
    if mask & SQLITE_SHM_UNLOCK:
        out.append("UNLOCK")
    if mask & SQLITE_SHM_SHARED:
        out.append("SHARED")
    if mask & SQLITE_SHM_EXCLUSIVE:
        out.append("EXCLUSIVE")
    return out


def _cell_to_record(fields: tuple[Any, ...], proc_id: str) -> Optional[dict[str, Any]]:
    (
        _turn,
        seq,
        ts,
        te,
        ev_type,
        flags,
        rc,
        tid,
        conn_no,
        file_no,
        db_no,
        lvl_req,
        lvl_before,
        _lvl_after,
        role,
        shm_off,
        shm_n,
        shm_flags,
        ctx_level,
        stmt_no,
        active_stmts,
        txn_state,
        a0,
        a1,
        a2,
        a3,
        raw_text,
    ) = fields

    t_name = _EV_TYPE_NAMES.get(ev_type)
    if t_name is None:
        return None

    if te < ts:
        te = ts

    text = _decode_cstr(raw_text)
    role_str = _ROLE_NAMES[role] if 0 <= role < len(_ROLE_NAMES) else "other"
    ctx_str = _CTX_NAMES[ctx_level] if 0 <= ctx_level < len(_CTX_NAMES) else "N"
    txn_str = _TXN_NAMES[txn_state] if 0 <= txn_state < len(_TXN_NAMES) else "unk"

    rec: dict[str, Any] = {
        "v": SCHEMA_VERSION,
        "t": t_name,
        "p": proc_id,
        "seq": seq,
        "ts": ts,
        "te": te,
        "tid": tid,
        "recovered": True,
    }

    if t_name == "lock":
        rec.update({
            "file_no": file_no,
            "db_no": db_no,
            "conn_no": conn_no,
            "lvl_req": _lvl_str(lvl_req),
            "lvl_before": _lvl_str(lvl_before),
            "rc": rc,
            "ok": rc == 0,
            "ctx": ctx_str,
            "active": active_stmts,
            "txn": txn_str,
        })
        if stmt_no:
            rec["stmt_no"] = stmt_no
        if a0:
            rec["sql_id"] = f"{a0:016x}"
        if flags & LS_F_PROBE_HINT:
            rec["probe_hint"] = True
    elif t_name == "unlock":
        rec.update({
            "file_no": file_no,
            "db_no": db_no,
            "conn_no": conn_no,
            "lvl_to": _lvl_str(lvl_req),
            "lvl_before": _lvl_str(lvl_before),
            "rc": rc,
            "ctx": ctx_str,
            "active": active_stmts,
            "txn": txn_str,
        })
        if stmt_no:
            rec["stmt_no"] = stmt_no
    elif t_name == "chkres":
        rec.update({
            "file_no": file_no,
            "db_no": db_no,
            "conn_no": conn_no,
            "held": bool(a0),
            "rc": rc,
        })
    elif t_name == "shm_lock":
        rec.update({
            "file_no": file_no,
            "db_no": db_no,
            "conn_no": conn_no,
            "off": shm_off,
            "n": shm_n,
            "fl": _shm_flags_list(shm_flags),
            "rc": rc,
            "ok": rc == 0,
            "ctx": ctx_str,
            "active": active_stmts,
            "txn": txn_str,
            "shadow_shared": int(a1 & 0xFF),
            "shadow_excl": int(a2 & 0xFF),
        })
        if stmt_no:
            rec["stmt_no"] = stmt_no
    elif t_name == "sleep":
        rec["us"] = int(a0)
        if conn_no:
            rec["conn_no"] = conn_no
        if file_no:
            rec["file_no"] = file_no
    elif t_name == "db_open":
        rec.update({
            "db_no": db_no,
            "db_id": f"{int(a2)}:{int(a3)}:{int(a1)}",
            "path": text,
            "dev": int(a0),
            "ino": int(a1),
        })
    elif t_name == "file_open":
        rec.update({
            "file_no": file_no,
            "db_no": db_no,
            "role": role_str,
            "path": text,
            "flags": int(a0),
            "rc": rc,
        })
    elif t_name == "file_close":
        rec.update({
            "file_no": file_no,
            "db_no": db_no,
            "role": role_str,
            "rc": rc,
            "implicit_release": {
                "lvl": _lvl_str(lvl_before),
                "shm_shared": int(a0 & 0xFF),
                "shm_excl": int(a1 & 0xFF),
            },
        })
    elif t_name == "conn_open":
        rec.update({"conn_no": conn_no, "tid_open": tid})
    elif t_name == "conn_bind":
        rec.update({
            "conn_no": conn_no,
            "file_no": file_no,
            "db_no": db_no,
            "via": text or "file_pointer",
        })
    elif t_name == "conn_tag":
        rec.update({"conn_no": conn_no, "tag": text})
    elif t_name == "conn_close":
        rec.update({"conn_no": conn_no, "open_ns": int(a0), "stmts_total": int(a1)})
    elif t_name == "stmt_start":
        rec.update({
            "conn_no": conn_no,
            "stmt_no": stmt_no,
            "sql_id": f"{a0:016x}",
            "autocommit": bool(flags & LS_F_AUTOCOMMIT),
            "txn": txn_str,
            "active_after": active_stmts,
        })
    elif t_name == "stmt_end":
        rec.update({
            "conn_no": conn_no,
            "stmt_no": stmt_no,
            "dur_ns": int(a0),
            "txn": txn_str,
            "active_after": active_stmts,
        })
    elif t_name == "sql_def":
        rec.update({
            "sql_id": f"{a0:016x}",
            "len": int(a1),
            "truncated": bool(flags & LS_F_SQL_TRUNC),
            "text": text,
        })
    elif t_name == "txn":
        from_str = _TXN_NAMES[a0] if 0 <= a0 < len(_TXN_NAMES) else "unk"
        to_str = _TXN_NAMES[a1] if 0 <= a1 < len(_TXN_NAMES) else "unk"
        rec.update({"conn_no": conn_no, "from": from_str, "to": to_str})
    elif t_name == "app_error":
        rec.update({"rc": rc, "msg": text})
        if conn_no:
            rec["conn_no"] = conn_no
        if a3 and int(a3) != rc:
            rec["rcx"] = int(a3)
    elif t_name == "app_note":
        rec["text"] = text
        if conn_no:
            rec["conn_no"] = conn_no
    elif t_name == "sync":
        rec.update({"file_no": file_no, "role": role_str, "flags": int(a0), "rc": rc})
    elif t_name == "delete":
        rec.update({"path": text, "role": role_str, "sync_dir": int(a0), "rc": rc})
    elif t_name == "pragma":
        rec.update({"file_no": file_no, "conn_no": conn_no, "name": text, "rc": rc})
    elif t_name == "shm_map":
        rec.update({
            "file_no": file_no,
            "region": int(a0),
            "sz": int(a1),
            "extend": int(a2),
            "rc": rc,
        })
    elif t_name == "shm_unmap":
        rec.update({"file_no": file_no, "delete": int(a0), "rc": rc})
    elif t_name == "wal_peek":
        pgsz = 65536 if active_stmts == 1 else int(active_stmts)
        rec.update({
            "file_no": file_no,
            "conn_no": conn_no,
            "mx_frame": int((a0 >> 32) & 0xFFFFFFFF),
            "n_backfill": int(a0 & 0xFFFFFFFF),
            "n_backfill_attempted": int((a1 >> 32) & 0xFFFFFFFF),
            "read_marks": [
                int((a2 >> 32) & 0xFFFFFFFF),
                int(a2 & 0xFFFFFFFF),
                int((a3 >> 32) & 0xFFFFFFFF),
                int(a3 & 0xFFFFFFFF),
                int(stmt_no),
            ],
            "i_change": int(a1 & 0xFFFFFFFF),
            "torn": bool(flags & LS_F_WAL_TORN),
        })
        if pgsz > 0:
            rec["pgsz"] = pgsz

    return rec


def read_ring_header(data: bytes) -> RingHeader:
    if len(data) < RING_HEADER_SIZE:
        raise RingRecoverError(f"ring file too small ({len(data)} < {RING_HEADER_SIZE} bytes)")
    magic, version, cell_count, cell_size, flushed_upto, raw_pid, boot_mono_ns, pid, _res = (
        HEADER_STRUCT.unpack_from(data, 0)
    )
    if magic != LOCKSCOPE_RING_MAGIC:
        raise RingRecoverError(f"bad ring magic 0x{magic:08x} (expected 0x{LOCKSCOPE_RING_MAGIC:08x})")
    if version != RING_VERSION:
        raise RingRecoverError(f"unsupported ring version {version}")
    if cell_size != RING_CELL_SIZE:
        raise RingRecoverError(f"unsupported cell_size {cell_size} (expected {RING_CELL_SIZE})")
    if cell_count == 0 or (cell_count & (cell_count - 1)) != 0:
        raise RingRecoverError(f"invalid cell_count {cell_count} (must be power of 2)")

    return RingHeader(
        magic=magic,
        version=version,
        cell_count=cell_count,
        cell_size=cell_size,
        flushed_upto=flushed_upto,
        proc_id=_decode_cstr(raw_pid),
        boot_mono_ns=boot_mono_ns,
        pid=pid,
    )


_SAFE_PROC_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,16}$")


def _sanitize_proc_id(raw: str, fallback: str) -> str:
    if raw and _SAFE_PROC_ID_RE.match(raw):
        return raw
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", fallback)[:16]
    if not cleaned:
        raise RingRecoverError(f"invalid proc_id in ring header: {raw!r}")
    return cleaned


def recover_ring_file(
    ring_path: Path | str,
    out_path: Optional[Path | str] = None,
) -> tuple[Path, int]:
    """Salvage unflushed cells from a `proc-*.ring` file into `proc-*.recovered.jsonl`."""
    rpath = Path(ring_path)
    data = rpath.read_bytes()
    hdr = read_ring_header(data)

    stem_fallback = rpath.stem[len("proc-") :] if rpath.stem.startswith("proc-") else rpath.stem
    proc_id = _sanitize_proc_id(hdr.proc_id, stem_fallback)

    if out_path is None:
        target = rpath.with_name(f"proc-{proc_id}.recovered.jsonl")
    else:
        target = Path(out_path)

    records: list[dict[str, Any]] = []
    max_cells = min(hdr.cell_count, (len(data) - RING_HEADER_SIZE) // RING_CELL_SIZE)
    for idx in range(max_cells):
        offset = RING_HEADER_SIZE + idx * RING_CELL_SIZE
        fields = CELL_STRUCT.unpack_from(data, offset)
        turn = fields[0]
        # Vyukov ring: published cell has turn == ticket + 1; unflushed means (turn - 1) >= flushed_upto
        if turn == 0 or (turn - 1) < hdr.flushed_upto:
            continue
        rec = _cell_to_record(fields, proc_id)
        if rec is not None:
            records.append(rec)

    records.sort(key=lambda r: int(r["seq"]))
    target.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
    except OSError:
        pass
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")

    return target, len(records)


def recover_run_dir(run_dir: Path | str) -> list[tuple[Path, int]]:
    """Recover all `proc-*.ring` files in a run directory."""
    rdir = Path(run_dir)
    results: list[tuple[Path, int]] = []
    for ring_file in sorted(rdir.glob("proc-*.ring")):
        results.append(recover_ring_file(ring_file))
    return results
