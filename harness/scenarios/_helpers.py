"""Shared helpers for ground-truth scenarios (harness/scenarios/)."""

from __future__ import annotations

import ctypes
import os
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_LIB = ROOT / "build" / "liblockscope.so"

_EXTENSION_LOADED = False
_EXTENSION_LOCK = threading.Lock()
_VALID_JOURNAL_MODES = frozenset({"DELETE", "TRUNCATE", "PERSIST", "MEMORY", "WAL", "OFF"})


def ensure_lockscope_loaded(lib_path: str | Path = DEFAULT_LIB) -> None:
    """Load liblockscope.so once per process via a :memory: bootstrap connection."""
    global _EXTENSION_LOADED
    if _EXTENSION_LOADED:
        return
    with _EXTENSION_LOCK:
        if _EXTENSION_LOADED:
            return
        resolved = Path(lib_path).resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"LockScope library not found: {resolved}")
        boot = sqlite3.connect(":memory:")
        try:
            boot.enable_load_extension(True)
            boot.load_extension(str(resolved))
            boot.enable_load_extension(False)
        finally:
            boot.close()
        _EXTENSION_LOADED = True


def open_instrumented(
    db_path: str | Path,
    tag: str,
    *,
    busy_timeout_ms: int = 2500,
    lib_path: str | Path = DEFAULT_LIB,
) -> sqlite3.Connection:
    """Open an instrumented SQLite connection and tag it with `lockscope_tag`."""
    ensure_lockscope_loaded(lib_path)
    conn = sqlite3.connect(
        str(db_path),
        timeout=max(0.0, busy_timeout_ms / 1000.0),
        isolation_level=None,
    )
    conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
    conn.execute("SELECT lockscope_tag(?)", (tag,))
    return conn


def init_db(
    db_path: str | Path,
    journal_mode: str = "WAL",
    setup_sql: list[str] | None = None,
) -> None:
    """Create and initialize a SQLite database before launching instrumented workers."""
    jmode = journal_mode.strip().upper()
    if jmode not in _VALID_JOURNAL_MODES:
        raise ValueError(f"Invalid SQLite journal_mode: {journal_mode!r}")
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute(f"PRAGMA journal_mode={jmode}")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY AUTOINCREMENT, worker TEXT, val INTEGER, pad TEXT)"
        )
        conn.execute("INSERT INTO items(worker, val, pad) VALUES ('init', 0, 'seed')")
        if setup_sql:
            for stmt in setup_sql:
                conn.execute(stmt)
    finally:
        conn.close()


def note_app_error(
    conn: sqlite3.Connection,
    rc: int,
    msg: str,
    lib_path: str | Path = DEFAULT_LIB,
) -> None:
    """Record an observed application error via lockscope_note_error + lockscope_note."""
    try:
        lib = ctypes.CDLL(str(lib_path))
        fn = lib.lockscope_note_error
        fn.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p]
        fn.restype = ctypes.c_int
        fn(None, int(rc), msg.encode("utf-8")[:95])
    except OSError:
        pass
    try:
        conn.execute("SELECT lockscope_note(?)", (f"app_error:rc={rc}:{msg[:64]}",))
    except sqlite3.Error:
        pass


def flush_recorder(lib_path: str | Path = DEFAULT_LIB) -> None:
    """Flush the C recorder ring buffer before process exit if loaded."""
    try:
        lib = ctypes.CDLL(str(lib_path))
        lib.lockscope_flush()
    except OSError:
        pass


def worker_base_env(
    trace_dir: Path,
    *,
    instrumented: bool = True,
    lib_path: Path = DEFAULT_LIB,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    parts = [str(ROOT), str(ROOT / "analyzer")]
    if existing_pp:
        parts.append(existing_pp)
    env["PYTHONPATH"] = os.pathsep.join(parts)
    if instrumented:
        env["LOCKSCOPE_MODE"] = "record"
        env["LOCKSCOPE_DIR"] = str(trace_dir.parent)
        env["LOCKSCOPE_RUN_ID"] = trace_dir.name
        env["LOCKSCOPE_DEFAULT_VFS"] = "1"
        env["LOCKSCOPE_FLUSH_MS"] = "2"
        env["LOCKSCOPE_RING_FILE"] = "0"
        env["LOCKSCOPE_LIB"] = str(lib_path)
    else:
        env["LOCKSCOPE_MODE"] = "off"
        env.pop("LOCKSCOPE_DIR", None)
    if extra:
        env.update(extra)
    return env


def spawn_inline_worker(
    code: str,
    args: list[str],
    trace_dir: Path,
    *,
    instrumented: bool = True,
    pass_fds: tuple[int, ...] = (),
    lib_path: Path = DEFAULT_LIB,
    extra_env: dict[str, str] | None = None,
) -> subprocess.Popen[str]:
    env = worker_base_env(
        trace_dir,
        instrumented=instrumented,
        lib_path=lib_path,
        extra=extra_env,
    )
    return subprocess.Popen(
        [sys.executable, "-c", code, *args],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        pass_fds=pass_fds,
    )


def run_in_subprocess(
    module_name: str,
    fn_name: str,
    kwargs: dict[str, Any],
    trace_dir: Path,
    *,
    instrumented: bool = True,
    timeout_s: float = 45.0,
) -> tuple[int, str, str]:
    """Execute a scenario body inside a fresh instrumented subprocess (clean proc_start/proc_end)."""
    import json

    code = (
        f"import json, importlib\n"
        f"m = importlib.import_module({module_name!r})\n"
        f"getattr(m, {fn_name!r})(**json.loads({json.dumps(kwargs)!r}))\n"
    )
    proc = spawn_inline_worker(code, [], trace_dir, instrumented=instrumented)
    out, err = proc.communicate(timeout=timeout_s)
    return proc.returncode, out, err


def active_write_loop(conn: sqlite3.Connection, worker_name: str, duration_s: float) -> int:
    """Keep a write transaction actively executing INSERTs for duration_s seconds."""
    deadline = time.monotonic() + duration_s
    n = 0
    while time.monotonic() < deadline:
        conn.execute(
            "INSERT INTO items(worker, val, pad) VALUES (?, ?, ?)",
            (worker_name, n, "x" * 64),
        )
        n += 1
        time.sleep(0.015)
    return n
