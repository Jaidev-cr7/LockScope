#!/usr/bin/env python3
"""LockScope eBPF collector & normalizer (T4-EBPF-2).

Reads raw JSONL output from ``ebpf/lockscope_fcntl.bt`` (including ``os_fcntl``,
``os_exit``, and ``os_stop`` records) and normalizes it into strict
``lockscope.event/1`` JSONL matching ``schema/lockscope-event.schema.json``.

Can be used as a library (``normalize_ebpf_stream``) or CLI:
    python3 ebpf/collect.py --in raw.jsonl --out ebpf.jsonl [--db-id MAJ:MIN:INO] [--shm-ino INO]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, TextIO

SCHEMA_VERSION = 1

FCNTL_CMD_NAMES: dict[int, str] = {
    6: "F_SETLK",
    7: "F_SETLKW",
    37: "F_OFD_SETLK",
    38: "F_OFD_SETLKW",
}

FLOCK_TYPE_NAMES: dict[int, str] = {
    0: "F_RDLCK",
    1: "F_WRLCK",
    2: "F_UNLCK",
}

VALID_EBPF_TYPES = frozenset({"os_fcntl", "os_exit", "os_stop"})


@dataclass
class NormalizeStats:
    lines_read: int = 0
    records_emitted: int = 0
    lines_skipped: int = 0


def _decode_cmd(raw_cmd: Any) -> str:
    if isinstance(raw_cmd, str):
        if raw_cmd.isdigit():
            return FCNTL_CMD_NAMES.get(int(raw_cmd), f"CMD_{raw_cmd}")
        return raw_cmd
    if isinstance(raw_cmd, int) and not isinstance(raw_cmd, bool):
        return FCNTL_CMD_NAMES.get(raw_cmd, f"CMD_{raw_cmd}")
    return "UNKNOWN"


def _decode_l_type(raw_lt: Any) -> str:
    if isinstance(raw_lt, str):
        if raw_lt.isdigit():
            return FLOCK_TYPE_NAMES.get(int(raw_lt), f"TYPE_{raw_lt}")
        return raw_lt
    if isinstance(raw_lt, int) and not isinstance(raw_lt, bool):
        return FLOCK_TYPE_NAMES.get(raw_lt, f"TYPE_{raw_lt}")
    return "UNKNOWN"


def _resolve_db_id(raw: dict[str, Any], default_db_id: str | None) -> str:
    if raw.get("db_id"):
        return str(raw["db_id"])
    if "dev" in raw and "ino" in raw:
        dev = int(raw["dev"])
        ino = int(raw["ino"])
        maj = dev >> 20
        minor = dev & 0xFFFFF
        return f"{maj}:{minor}:{ino}"
    if "major" in raw and "minor" in raw and "ino" in raw:
        return f"{int(raw['major'])}:{int(raw['minor'])}:{int(raw['ino'])}"
    return default_db_id or "0:0:0"


def _classify_file(
    raw: dict[str, Any],
    *,
    db_ino: int | None = None,
    shm_ino: int | None = None,
) -> str:
    fval = raw.get("file")
    if isinstance(fval, str) and fval in ("db", "shm"):
        return fval
    ino: int | None = None
    if "ino" in raw:
        try:
            ino = int(raw["ino"])
        except (TypeError, ValueError):
            ino = None
    elif "db_id" in raw:
        parts = str(raw["db_id"]).split(":")
        if len(parts) == 3 and parts[2].isdigit():
            ino = int(parts[2])
    if ino is not None:
        if shm_ino is not None and ino == shm_ino:
            return "shm"
        if db_ino is not None and ino == db_ino:
            return "db"
    # Fallback heuristic from SQLite lock byte offsets
    start = raw.get("start")
    if isinstance(start, int):
        if start >= 0x40000000:
            return "db"
        if 120 <= start <= 128:
            return "shm"
    return "db"


def normalize_record(
    raw: dict[str, Any],
    *,
    seq: int,
    default_db_id: str | None = None,
    db_ino: int | None = None,
    shm_ino: int | None = None,
) -> dict[str, Any] | None:
    """Normalize one raw bpftrace dict into a schema-valid LockScope v1 record."""
    t = raw.get("t")
    if t not in VALID_EBPF_TYPES:
        return None

    try:
        ts = int(raw["ts"])
        te = int(raw.get("te", ts))
    except (KeyError, TypeError, ValueError):
        return None
    if ts < 0:
        return None
    if te < ts:
        te = ts

    try:
        pid = int(raw["pid"])
    except (KeyError, TypeError, ValueError):
        return None
    tid = int(raw.get("tid", pid))

    base: dict[str, Any] = {
        "v": SCHEMA_VERSION,
        "t": t,
        "seq": seq,
        "ts": ts,
        "te": te,
        "src": "ebpf",
        "pid": pid,
        "tid": tid,
    }

    if t == "os_fcntl":
        try:
            start = int(raw["start"])
            length = int(raw["len"])
            ret = int(raw["ret"])
        except (KeyError, TypeError, ValueError):
            return None
        file_kind = _classify_file(raw, db_ino=db_ino, shm_ino=shm_ino)
        db_id = _resolve_db_id(raw, default_db_id)
        # If this is a -shm lock and caller provided canonical main db_id, attach main db_id
        if file_kind == "shm" and default_db_id:
            db_id = default_db_id
        base.update({
            "comm": str(raw.get("comm", ""))[:32],
            "db_id": db_id,
            "file": file_kind,
            "cmd": _decode_cmd(raw.get("cmd")),
            "l_type": _decode_l_type(raw.get("l_type")),
            "start": start,
            "len": length,
            "ret": ret,
        })
        return base

    if t == "os_exit":
        base["code"] = int(raw.get("code", 0))
        return base

    if t == "os_stop":
        base["sig"] = int(raw.get("sig", 0))
        return base

    return None


def normalize_ebpf_stream(
    lines: Iterable[str],
    *,
    default_db_id: str | None = None,
    db_ino: int | None = None,
    shm_ino: int | None = None,
    stats: NormalizeStats | None = None,
) -> Iterator[dict[str, Any]]:
    """Parse raw bpftrace output lines, skipping banners/malformed lines cleanly."""
    st = stats if stats is not None else NormalizeStats()
    seq = 0
    for line in lines:
        st.lines_read += 1
        text = line.strip()
        if not text or not text.startswith("{"):
            st.lines_skipped += 1
            continue
        try:
            raw = json.loads(text)
        except json.JSONDecodeError:
            st.lines_skipped += 1
            continue
        if not isinstance(raw, dict):
            st.lines_skipped += 1
            continue
        norm = normalize_record(
            raw,
            seq=seq,
            default_db_id=default_db_id,
            db_ino=db_ino,
            shm_ino=shm_ino,
        )
        if norm is None:
            st.lines_skipped += 1
            continue
        seq += 1
        st.records_emitted += 1
        yield norm


def normalize_file(
    in_stream: TextIO,
    out_stream: TextIO,
    *,
    default_db_id: str | None = None,
    db_ino: int | None = None,
    shm_ino: int | None = None,
) -> NormalizeStats:
    stats = NormalizeStats()
    for rec in normalize_ebpf_stream(
        in_stream,
        default_db_id=default_db_id,
        db_ino=db_ino,
        shm_ino=shm_ino,
        stats=stats,
    ):
        out_stream.write(json.dumps(rec, separators=(",", ":")) + "\n")
    out_stream.flush()
    return stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Normalize raw bpftrace output into LockScope v1 JSONL (ebpf.jsonl)."
    )
    parser.add_argument("--in", dest="in_path", default="-", help="Input raw file or '-' for stdin")
    parser.add_argument("--out", dest="out_path", default="-", help="Output JSONL file or '-' for stdout")
    parser.add_argument("--db-id", default=None, help="Canonical main DB id (major:minor:ino)")
    parser.add_argument("--db-ino", type=int, default=None, help="Main DB inode number")
    parser.add_argument("--shm-ino", type=int, default=None, help="WAL -shm inode number")
    args = parser.parse_args(argv)

    in_fh = sys.stdin if args.in_path == "-" else Path(args.in_path).open("r", encoding="utf-8")
    if args.out_path == "-":
        out_fh = sys.stdout
    else:
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(args.out_path, open_flags, 0o600)
        os.chmod(fd, 0o600)
        out_fh = os.fdopen(fd, "w", encoding="utf-8")
    try:
        normalize_file(
            in_fh,
            out_fh,
            default_db_id=args.db_id,
            db_ino=args.db_ino,
            shm_ino=args.shm_ino,
        )
    finally:
        if in_fh is not sys.stdin:
            in_fh.close()
        if out_fh is not sys.stdout:
            out_fh.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
