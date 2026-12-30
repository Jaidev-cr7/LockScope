"""OS lock sampler producing schema-valid os_snapshot JSONL records (T3-07)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, Optional

from lockscope.model import SCHEMA_VERSION
from lockscope.oslocks import (
    decode_sqlite_lock,
    probe_macos_fcntl_locks,
    read_proc_locks,
    read_proc_metadata,
    sample_windows_locks,
)


def read_boot_id(path: str | Path = "/proc/sys/kernel/random/boot_id") -> str:
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"


def _dev_major_minor(st_dev: int) -> tuple[int, int]:
    maj_fn = getattr(os, "major", None)
    min_fn = getattr(os, "minor", None)
    if maj_fn is not None and min_fn is not None:
        return int(maj_fn(st_dev)), int(min_fn(st_dev))
    return int(st_dev), 0


def stat_db_identities(db_path: Path | str) -> tuple[str, dict[str, tuple[str, str]], list[str]]:
    """Stat main DB and optional -shm file.

    Returns (primary_db_id, dev_ino -> (file_kind, path_str), gaps).
    """
    p = Path(db_path)
    gaps: list[str] = []
    targets: dict[str, tuple[str, str]] = {}

    st_db = os.stat(p)
    maj, mn = _dev_major_minor(st_db.st_dev)
    db_id = f"{maj}:{mn}:{st_db.st_ino}"
    targets[db_id] = ("db", str(p))

    shm_path = Path(f"{p}-shm")
    if shm_path.exists():
        try:
            st_shm = os.stat(shm_path)
            smaj, smn = _dev_major_minor(st_shm.st_dev)
            shm_id = f"{smaj}:{smn}:{st_shm.st_ino}"
            targets[shm_id] = ("shm", str(shm_path))
        except OSError as exc:
            gaps.append(f"stat {shm_path}: {exc}")

    return db_id, targets, gaps


def sample_db_locks(
    db_path: Path | str,
    *,
    seq: int = 0,
    src: str = "sampler",
    boot_id: Optional[str] = None,
    proc_locks_path: str | Path = "/proc/locks",
    proc_root: str | Path = "/proc",
    platform_name: Optional[str] = None,
) -> dict[str, Any]:
    """Capture a single schema-valid `os_snapshot` record for db_path (and its -shm)."""
    db_id, targets, gaps = stat_db_identities(db_path)
    ts = time.monotonic_ns()
    plat = (platform_name if platform_name is not None else sys.platform).lower()

    if plat == "darwin":
        locks_out, mac_gaps = probe_macos_fcntl_locks(db_path)
        gaps.extend(mac_gaps)
        return {
            "v": SCHEMA_VERSION,
            "t": "os_snapshot",
            "src": src,
            "seq": seq,
            "ts": ts,
            "te": ts,
            "db_id": db_id,
            "boot_id": boot_id if boot_id is not None else read_boot_id(),
            "locks": locks_out,
            "gaps": gaps,
        }

    if plat in ("win32", "cygwin", "msys"):
        locks_out, win_gaps = sample_windows_locks(db_path)
        gaps.extend(win_gaps)
        return {
            "v": SCHEMA_VERSION,
            "t": "os_snapshot",
            "src": src,
            "seq": seq,
            "ts": ts,
            "te": ts,
            "db_id": db_id,
            "boot_id": boot_id if boot_id is not None else read_boot_id(),
            "locks": locks_out,
            "gaps": gaps,
        }

    entries, read_gaps = read_proc_locks(proc_locks_path)
    gaps.extend(read_gaps)

    locks_out: list[dict[str, Any]] = []
    meta_cache: dict[tuple[int, str], dict[str, Any]] = {}

    for entry in entries:
        target = targets.get(entry.dev_ino)
        if target is None:
            continue
        file_kind, _ = target
        decoded = decode_sqlite_lock(file_kind, entry.start, entry.end, mode=entry.mode)

        cache_key = (entry.pid, entry.dev_ino)
        if cache_key not in meta_cache:
            meta, mgaps = read_proc_metadata(
                entry.pid, target_dev_ino=entry.dev_ino, proc_root=proc_root
            )
            gaps.extend(mgaps)
            meta_cache[cache_key] = meta
        else:
            meta = meta_cache[cache_key]

        if meta.get("pid_reused"):
            # Discard row if PID was reused mid-snapshot (ARCHITECTURE.md §9)
            continue

        row: dict[str, Any] = {
            "kind": entry.kind,
            "mode": entry.mode,
            "pid": entry.pid,
            "pid_ns_ok": entry.pid_ns_ok,
            "file": file_kind,
            "start": entry.start,
            "end": entry.end if entry.end is not None else -1,
            "decoded": decoded,
            "waiting": entry.waiting,
        }
        if "start_ticks" in meta:
            row["start_ticks"] = meta["start_ticks"]
        if "fd" in meta:
            row["fd"] = meta["fd"]
        if "comm" in meta:
            row["comm"] = meta["comm"]
        if "cmdline" in meta:
            row["cmdline"] = meta["cmdline"]
        locks_out.append(row)

    return {
        "v": SCHEMA_VERSION,
        "t": "os_snapshot",
        "src": src,
        "seq": seq,
        "ts": ts,
        "te": ts,
        "db_id": db_id,
        "boot_id": boot_id if boot_id is not None else read_boot_id(),
        "locks": locks_out,
        "gaps": gaps,
    }


def _lock_signature(locks: list[dict[str, Any]]) -> tuple[tuple[Any, ...], ...]:
    """Canonical change-detection key for an os_snapshot's lock list."""
    sig = [
        (
            r.get("kind"),
            r.get("mode"),
            r.get("pid"),
            r.get("file"),
            r.get("start"),
            r.get("end"),
            r.get("decoded"),
            r.get("waiting"),
        )
        for r in locks
    ]
    sig.sort()
    return tuple(sig)


class LockSampler:
    """Change-only OS lock polling loop writing `os_snapshot` JSONL records."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        src: str = "sampler",
        boot_id: Optional[str] = None,
        proc_locks_path: str | Path = "/proc/locks",
        proc_root: str | Path = "/proc",
    ) -> None:
        self.db_path = Path(db_path)
        self.src = src
        self.boot_id = boot_id if boot_id is not None else read_boot_id()
        self.proc_locks_path = proc_locks_path
        self.proc_root = proc_root
        self._seq = 0
        self._last_sig: Optional[tuple[tuple[Any, ...], ...]] = None

    def sample_if_changed(self, *, force: bool = False) -> Optional[dict[str, Any]]:
        snap = sample_db_locks(
            self.db_path,
            seq=self._seq,
            src=self.src,
            boot_id=self.boot_id,
            proc_locks_path=self.proc_locks_path,
            proc_root=self.proc_root,
        )
        sig = _lock_signature(snap["locks"])
        if not force and self._last_sig is not None and sig == self._last_sig:
            return None
        self._last_sig = sig
        self._seq += 1
        return snap

    def poll_loop(
        self,
        out_path: Path | str,
        *,
        interval_ms: float = 20.0,
        duration_s: Optional[float] = None,
        max_records: Optional[int] = None,
        stop_event: Optional[threading.Event] = None,
    ) -> int:
        """Poll `/proc/locks` and append change-only `os_snapshot` lines to out_path."""
        out = Path(out_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        deadline = (time.monotonic() + duration_s) if duration_s is not None else None
        written = 0
        interval_s = max(0.001, interval_ms / 1000.0)

        with out.open("a", encoding="utf-8") as fh:
            while True:
                if stop_event is not None and stop_event.is_set():
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    break
                if max_records is not None and written >= max_records:
                    break

                snap = self.sample_if_changed(force=(written == 0))
                if snap is not None:
                    fh.write(json.dumps(snap, separators=(",", ":")) + "\n")
                    fh.flush()
                    written += 1

                if max_records is not None and written >= max_records:
                    break
                if stop_event is not None:
                    if stop_event.wait(interval_s):
                        break
                else:
                    time.sleep(interval_s)

        return written
