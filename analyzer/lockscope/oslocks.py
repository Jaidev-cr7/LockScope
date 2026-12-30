"""Cross-platform OS lock inspection for SQLite lock diagnosis (ARCHITECTURE.md §14, T3-07)."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import struct
import subprocess
import sys
from typing import Any, Callable, Optional

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows
    _fcntl = None  # type: ignore[assignment]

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


# ---------------------------------------------------------------------------
# Cross-platform OS lock capability & macOS / Windows adapters
# ---------------------------------------------------------------------------

def get_os_lock_capability(platform_name: Optional[str] = None) -> dict[str, Any]:
    """Return structured OS lock inspection capability for the current or given platform."""
    plat = (platform_name if platform_name is not None else sys.platform).lower()
    if plat.startswith("linux"):
        return {
            "platform": "linux",
            "supported": True,
            "granularity": "full_proc_locks",
            "limits": [],
        }
    if plat == "darwin":
        return {
            "platform": "darwin",
            "supported": True,
            "granularity": "f_getlk_single_holder",
            "limits": [
                "macos_f_getlk_single_holder_only: fcntl(F_GETLK) returns at most one conflicting holder per byte range and cannot enumerate all concurrent SHARED holders",
            ],
        }
    if plat in ("win32", "cygwin", "msys"):
        return {
            "platform": "win32",
            "supported": False,
            "granularity": "none",
            "limits": [
                "windows_no_proc_locks_api: Windows LockFileEx has no unprivileged API to enumerate external lock holders",
            ],
        }
    return {
        "platform": plat,
        "supported": False,
        "granularity": "none",
        "limits": [f"unsupported_os_lock_platform: {plat}"],
    }


def _macos_ps_metadata(pid: int) -> tuple[dict[str, Any], list[str]]:
    """Best-effort process metadata on macOS via `ps -o ppid=,comm=,args= -p <pid>`."""
    if pid <= 0:
        return {"pid": pid, "pid_ns_ok": False}, []
    meta: dict[str, Any] = {"pid": pid, "pid_ns_ok": True}
    gaps: list[str] = []
    try:
        proc = subprocess.run(
            ["ps", "-o", "ppid=,comm=,args=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        gaps.append(f"ps -p {pid}: {exc}")
        return meta, gaps

    line = proc.stdout.strip()
    if not line:
        gaps.append(f"ps -p {pid}: process not found")
        return meta, gaps

    parts = line.split(None, 2)
    try:
        meta["ppid"] = int(parts[0])
    except (ValueError, IndexError):
        pass
    if len(parts) >= 2:
        meta["comm"] = os.path.basename(parts[1])
    if len(parts) >= 3:
        meta["cmdline"] = parts[2][:256]
    elif len(parts) >= 2:
        meta["cmdline"] = parts[1][:256]
    return meta, gaps


# macOS (darwin) struct flock layout (64-bit):
#   off_t l_start (q), off_t l_len (q), pid_t l_pid (i), short l_type (h), short l_whence (h)
_DARWIN_FLOCK_FMT = "@qqihh"
_DARWIN_F_RDLCK = 1
_DARWIN_F_UNLCK = 2
_DARWIN_F_WRLCK = 3


def _darwin_pack_flock(l_type: int, l_whence: int, l_start: int, l_len: int, l_pid: int = 0) -> bytes:
    return struct.pack(_DARWIN_FLOCK_FMT, l_start, l_len, l_pid, l_type, l_whence)


def _darwin_unpack_flock(buf: bytes) -> tuple[int, int, int, int, int]:
    """Return (l_type, l_whence, l_start, l_len, l_pid)."""
    l_start, l_len, l_pid, l_type, l_whence = struct.unpack(_DARWIN_FLOCK_FMT, buf)
    return l_type, l_whence, l_start, l_len, l_pid


def probe_macos_fcntl_locks(
    db_path: Path | str,
    *,
    fcntl_fn: Optional[Callable[[int, int, bytes], bytes]] = None,
    ps_fn: Optional[Callable[[int], tuple[dict[str, Any], list[str]]]] = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Probe SQLite main DB and -shm byte ranges on macOS via non-blocking fcntl(F_GETLK).

    Always appends `"macos_f_getlk_single_holder_only"` to gaps because F_GETLK
    returns at most one conflicting holder per probed range.
    """
    gaps: list[str] = ["macos_f_getlk_single_holder_only"]
    locks_out: list[dict[str, Any]] = []

    if fcntl_fn is None:
        if _fcntl is None:
            gaps.append("fcntl unavailable on this platform")
            return locks_out, gaps
        fcntl_fn = _fcntl.fcntl
        f_getlk = _fcntl.F_GETLK
        f_rdlck = _fcntl.F_RDLCK
        f_unlck = _fcntl.F_UNLCK
        f_wrlck = _fcntl.F_WRLCK
    else:
        f_getlk = getattr(_fcntl, "F_GETLK", 7) if _fcntl is not None else 7
        f_rdlck = _DARWIN_F_RDLCK
        f_unlck = _DARWIN_F_UNLCK
        f_wrlck = _DARWIN_F_WRLCK

    ps_lookup = ps_fn if ps_fn is not None else _macos_ps_metadata
    meta_cache: dict[int, dict[str, Any]] = {}

    db_p = Path(db_path)
    shm_p = Path(f"{db_p}-shm")

    probe_plan: list[tuple[Path, str, list[tuple[int, int]]]] = [
        (
            db_p,
            "db",
            [
                (PENDING_BYTE, 1),
                (RESERVED_BYTE, 1),
                (SHARED_FIRST, SHARED_SIZE),
            ],
        ),
    ]
    if shm_p.exists():
        probe_plan.append(
            (
                shm_p,
                "shm",
                [(SHM_BASE + i, 1) for i in range(len(SHM_SLOT_NAMES))] + [(SHM_DMS_BYTE, 1)],
            )
        )

    for target_path, file_kind, ranges in probe_plan:
        fd: Optional[int] = None
        try:
            fd = os.open(target_path, os.O_RDONLY)
        except OSError as exc:
            gaps.append(f"open {target_path}: {exc}")
            continue

        try:
            for start, length in ranges:
                probe_buf = _darwin_pack_flock(f_wrlck, os.SEEK_SET, start, length, 0)
                try:
                    res_buf = fcntl_fn(fd, f_getlk, probe_buf)
                except OSError as exc:
                    gaps.append(f"fcntl(F_GETLK) {target_path} [{start}+{length}]: {exc}")
                    continue

                l_type, _whence, r_start, r_len, r_pid = _darwin_unpack_flock(res_buf)
                if l_type == f_unlck or r_pid <= 0:
                    continue

                mode = "WRITE" if l_type == f_wrlck else ("READ" if l_type == f_rdlck else "WRITE")
                r_end: Optional[int] = (r_start + r_len - 1) if r_len > 0 else None
                decoded = decode_sqlite_lock(file_kind, r_start, r_end, mode=mode)

                if r_pid not in meta_cache:
                    meta, mgaps = ps_lookup(r_pid)
                    gaps.extend(mgaps)
                    meta_cache[r_pid] = meta
                else:
                    meta = meta_cache[r_pid]

                row: dict[str, Any] = {
                    "kind": "POSIX",
                    "mode": mode,
                    "pid": r_pid,
                    "pid_ns_ok": True,
                    "file": file_kind,
                    "start": r_start,
                    "end": r_end if r_end is not None else -1,
                    "decoded": decoded,
                    "waiting": False,
                }
                if "comm" in meta:
                    row["comm"] = meta["comm"]
                if "cmdline" in meta:
                    row["cmdline"] = meta["cmdline"]
                if "ppid" in meta:
                    row["ppid"] = meta["ppid"]
                locks_out.append(row)
        finally:
            if fd is not None:
                os.close(fd)

    return locks_out, gaps


def sample_windows_locks(db_path: Path | str) -> tuple[list[dict[str, Any]], list[str]]:
    """Windows OS lock adapter: never invents holders; reports explicit API gap."""
    _ = db_path
    return [], [
        "windows_no_proc_locks_api: Windows LockFileEx has no unprivileged API to enumerate external lock holders",
    ]
