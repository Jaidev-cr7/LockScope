"""Linux /proc/locks and /proc/<pid> parser for SQLite lock diagnosis (ARCHITECTURE.md §14, T3-07)."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
from typing import Any, Optional

# SQLite unix VFS lock byte ranges (ARCHITECTURE.md §5.1 & §5.2)
PENDING_BYTE = 0x40000000          # 1073741824
RESERVED_BYTE = PENDING_BYTE + 1   # 1073741825
SHARED_FIRST = PENDING_BYTE + 2    # 1073741826
SHARED_SIZE = 510
SHARED_LAST = SHARED_FIRST + SHARED_SIZE - 1  # 1073742335

SHM_BASE = 120
SHM_DMS_BYTE = 128
SHM_SLOT_NAMES: tuple[str, ...] = (
    "WAL_WRITE",
    "WAL_CKPT",
    "WAL_RECOVER",
    "WAL_READ0",
    "WAL_READ1",
    "WAL_READ2",
    "WAL_READ3",
    "WAL_READ4",
)


@dataclass(slots=True)
class ProcLockEntry:
    """One parsed row from /proc/locks."""

    lock_id: str
    waiting: bool
    kind: str       # POSIX, FLOCK, OFDLCK, LEASE, ...
    advisory: str   # ADVISORY, MANDATORY, ...
    mode: str       # READ, WRITE
    pid: int        # 0 if OFD/cross-namespace (-1 or 0 in /proc/locks)
    pid_ns_ok: bool
    major: int
    minor: int
    ino: int
    start: int
    end: Optional[int]  # None represents EOF

    @property
    def dev_ino(self) -> str:
        return f"{self.major}:{self.minor}:{self.ino}"


def _ranges_overlap(a_start: int, a_end: Optional[int], b_start: int, b_end: int) -> bool:
    if a_start > b_end:
        return False
    if a_end is not None and a_end < b_start:
        return False
    return True


def decode_sqlite_lock(
    file_kind: str,
    start: int,
    end: Optional[int],
    mode: str = "READ",
) -> str:
    """Decode a kernel byte-range lock on a SQLite main DB or -shm file."""
    if file_kind == "db":
        has_pending = _ranges_overlap(start, end, PENDING_BYTE, PENDING_BYTE)
        has_reserved = _ranges_overlap(start, end, RESERVED_BYTE, RESERVED_BYTE)
        has_shared = _ranges_overlap(start, end, SHARED_FIRST, SHARED_LAST)
        if has_shared:
            return "EXCLUSIVE" if mode.upper() == "WRITE" else "SHARED"
        if has_pending and has_reserved:
            return "PENDING+RESERVED"
        if has_reserved:
            return "RESERVED"
        if has_pending:
            return "PENDING"
        return "OTHER"

    if file_kind == "shm":
        slots = [
            idx
            for idx in range(len(SHM_SLOT_NAMES))
            if _ranges_overlap(start, end, SHM_BASE + idx, SHM_BASE + idx)
        ]
        if len(slots) == 1:
            return SHM_SLOT_NAMES[slots[0]]
        if len(slots) > 1:
            return f"{SHM_SLOT_NAMES[slots[0]]}..{SHM_SLOT_NAMES[slots[-1]]}"
        if _ranges_overlap(start, end, SHM_DMS_BYTE, SHM_DMS_BYTE):
            return "SHM_DMS"
        return "OTHER"

    return "OTHER"


def is_blocker_lock(decoded: str) -> bool:
    """Return False for non-blocking sentinel locks like SHM_DMS."""
    return decoded != "SHM_DMS"


def parse_proc_locks_line(line: str) -> Optional[ProcLockEntry]:
    """Parse a single line from /proc/locks; returns None if blank or malformed."""
    stripped = line.strip()
    if not stripped:
        return None
    parts = stripped.split()
    if len(parts) < 8:
        return None

    lock_id = parts[0].rstrip(":")
    idx = 1
    waiting = False
    if parts[idx] == "->":
        waiting = True
        idx += 1

    if len(parts) < idx + 7:
        return None

    kind = parts[idx].upper()
    advisory = parts[idx + 1].upper()
    mode = parts[idx + 2].upper()

    try:
        raw_pid = int(parts[idx + 3])
    except ValueError:
        return None
    pid_ns_ok = raw_pid > 0
    pid = raw_pid if raw_pid > 0 else 0

    dev_ino_parts = parts[idx + 4].split(":")
    if len(dev_ino_parts) != 3:
        return None
    try:
        # /proc/locks formats major and minor in hex, inode in decimal
        major = int(dev_ino_parts[0], 16)
        minor = int(dev_ino_parts[1], 16)
        ino = int(dev_ino_parts[2], 10)
    except ValueError:
        return None

    try:
        start = int(parts[idx + 5], 10)
    except ValueError:
        return None

    end_tok = parts[idx + 6]
    if end_tok.upper() == "EOF":
        end: Optional[int] = None
    else:
        try:
            end = int(end_tok, 10)
        except ValueError:
            return None

    return ProcLockEntry(
        lock_id=lock_id,
        waiting=waiting,
        kind=kind,
        advisory=advisory,
        mode=mode,
        pid=pid,
        pid_ns_ok=pid_ns_ok,
        major=major,
        minor=minor,
        ino=ino,
        start=start,
        end=end,
    )


def parse_proc_locks(text: str) -> list[ProcLockEntry]:
    """Parse full contents of /proc/locks."""
    entries: list[ProcLockEntry] = []
    for line in text.splitlines():
        entry = parse_proc_locks_line(line)
        if entry is not None:
            entries.append(entry)
    return entries


def read_proc_locks(path: str | Path = "/proc/locks") -> tuple[list[ProcLockEntry], list[str]]:
    """Read and parse /proc/locks, recording any OSError in gaps."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], [f"read {path}: {exc}"]
    return parse_proc_locks(text), []


def parse_proc_stat_start_ticks(stat_text: str) -> Optional[int]:
    """Extract field 22 (starttime in clock ticks) from /proc/<pid>/stat text."""
    rparen = stat_text.rfind(")")
    if rparen < 0:
        return None
    rest = stat_text[rparen + 1 :].split()
    # Field 3 is rest[0], so field 22 is rest[19]
    if len(rest) <= 19:
        return None
    try:
        return int(rest[19])
    except ValueError:
        return None


def read_proc_stat_start_ticks(
    pid: int,
    *,
    proc_root: str | Path = "/proc",
) -> tuple[Optional[int], Optional[str]]:
    """Read field 22 (start_ticks) from /proc/<pid>/stat."""
    stat_path = Path(proc_root) / str(pid) / "stat"
    try:
        text = stat_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return None, f"read {stat_path}: {exc}"
    ticks = parse_proc_stat_start_ticks(text)
    if ticks is None:
        return None, f"parse {stat_path}: malformed stat"
    return ticks, None


def read_proc_fdinfo_matching_fd(
    pid: int,
    target_dev_ino: str,
    *,
    proc_root: str | Path = "/proc",
) -> tuple[Optional[int], Optional[str], list[str]]:
    """Find an fd in /proc/<pid>/fdinfo holding a lock on target_dev_ino.

    Returns (fd_num, target_path, gaps).
    """
    gaps: list[str] = []
    fdinfo_dir = Path(proc_root) / str(pid) / "fdinfo"
    fd_dir = Path(proc_root) / str(pid) / "fd"

    try:
        entries = sorted(fdinfo_dir.iterdir(), key=lambda p: int(p.name) if p.name.isdigit() else -1)
    except OSError as exc:
        return None, None, [f"list {fdinfo_dir}: {exc}"]

    for info_file in entries:
        if not info_file.name.isdigit():
            continue
        fd_num = int(info_file.name)
        try:
            text = info_file.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            gaps.append(f"read {info_file}: {exc}")
            continue

        matched = False
        for line in text.splitlines():
            if not line.startswith("lock:"):
                continue
            # Format: lock:\t1: POSIX  ADVISORY  WRITE 1234 08:01:987654 ...
            body = line.split(":", 1)[1].strip()
            parsed = parse_proc_locks_line(body)
            if parsed is not None and parsed.dev_ino == target_dev_ino:
                matched = True
                break

        if matched:
            fd_target: Optional[str] = None
            try:
                fd_target = os.readlink(fd_dir / str(fd_num))
            except OSError as exc:
                gaps.append(f"readlink {fd_dir / str(fd_num)}: {exc}")
            return fd_num, fd_target, gaps

    return None, None, gaps


def read_proc_metadata(
    pid: int,
    *,
    target_dev_ino: Optional[str] = None,
    proc_root: str | Path = "/proc",
) -> tuple[dict[str, Any], list[str]]:
    """Best-effort read of /proc/<pid> metadata with PID-reuse guard.

    Never raises on permission or race errors; records them in gaps[].
    """
    if pid <= 0:
        return {"pid": pid, "pid_ns_ok": False}, []

    gaps: list[str] = []
    meta: dict[str, Any] = {"pid": pid, "pid_ns_ok": True}
    pdir = Path(proc_root) / str(pid)

    ticks_before, err = read_proc_stat_start_ticks(pid, proc_root=proc_root)
    if err:
        gaps.append(err)
    if ticks_before is not None:
        meta["start_ticks"] = ticks_before

    try:
        meta["comm"] = (pdir / "comm").read_text(encoding="utf-8", errors="replace").strip()
    except OSError as exc:
        gaps.append(f"read {pdir / 'comm'}: {exc}")

    try:
        raw_cmd = (pdir / "cmdline").read_bytes()
        parts = [seg.decode("utf-8", errors="replace") for seg in raw_cmd.split(b"\x00") if seg]
        meta["cmdline"] = " ".join(parts)[:256]
    except OSError as exc:
        gaps.append(f"read {pdir / 'cmdline'}: {exc}")

    if target_dev_ino is not None:
        fd_num, fd_path, fd_gaps = read_proc_fdinfo_matching_fd(
            pid, target_dev_ino, proc_root=proc_root
        )
        gaps.extend(fd_gaps)
        if fd_num is not None:
            meta["fd"] = fd_num
        if fd_path is not None:
            meta["fd_path"] = fd_path

    # PID-reuse guard: verify start_ticks did not change during metadata reads
    if ticks_before is not None:
        ticks_after, err2 = read_proc_stat_start_ticks(pid, proc_root=proc_root)
        if err2:
            gaps.append(err2)
        elif ticks_after != ticks_before:
            gaps.append(f"pid {pid} reused during snapshot ({ticks_before} -> {ticks_after})")
            meta["pid_reused"] = True

    return meta, gaps
