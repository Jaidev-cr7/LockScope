"""Core Python driver wrapping stdlib sqlite3 with LockScope VFS + C API (T4-PY)."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
import sqlite3
import sys
import threading
from typing import Any, Iterable, Optional
from urllib.parse import quote
import warnings

MIN_SQLITE_VERSION = (3, 35, 0)


class _LsStatsStruct(ctypes.Structure):
    _fields_ = [
        ("events_emitted", ctypes.c_uint64),
        ("events_dropped", ctypes.c_uint64),
        ("dropped_lock", ctypes.c_uint64),
        ("dropped_ctx", ctypes.c_uint64),
        ("dropped_info", ctypes.c_uint64),
        ("flushes", ctypes.c_uint64),
        ("max_ring_fill", ctypes.c_uint32),
        ("ring_cells", ctypes.c_uint32),
    ]


_install_lock = threading.Lock()
_installed_info: Optional[dict[str, Any]] = None
_cdll: Optional[ctypes.CDLL] = None
_ctx_token_seq = 0
_ctx_token_lock = threading.Lock()


def _next_token() -> int:
    global _ctx_token_seq
    with _ctx_token_lock:
        _ctx_token_seq += 1
        return _ctx_token_seq


def _platform_lib_candidates(base_dir: Path) -> list[Path]:
    """Return ordered native library candidate paths under base_dir for the current OS."""
    build = base_dir / "build"
    if sys.platform == "darwin":
        return [
            build / "liblockscope.dylib",
            build / "liblockscope.so",
        ]
    if sys.platform == "win32":
        return [
            build / "Release" / "lockscope.dll",
            build / "Debug" / "lockscope.dll",
            build / "lockscope.dll",
            build / "Release" / "liblockscope.dll",
            build / "Debug" / "liblockscope.dll",
            build / "liblockscope.dll",
        ]
    return [build / "liblockscope.so"]


def find_library(lib_path: Optional[str | Path] = None) -> Path:
    """Locate the LockScope native library via explicit argument, LOCKSCOPE_LIB env, or repo build/."""
    candidates: list[Path] = []
    if lib_path is not None:
        candidates.append(Path(lib_path))
    env_lib = os.environ.get("LOCKSCOPE_LIB")
    if env_lib:
        candidates.append(Path(env_lib))
    repo_root = Path(__file__).resolve().parents[3]
    candidates.extend(_platform_lib_candidates(repo_root))
    candidates.extend(_platform_lib_candidates(Path.cwd()))

    seen: set[str] = set()
    unique: list[Path] = []
    for cand in candidates:
        key = str(cand)
        if key not in seen:
            seen.add(key)
            unique.append(cand)

    for cand in unique:
        if cand.is_file():
            return cand.resolve()
    searched = ", ".join(str(c) for c in unique)
    raise FileNotFoundError(f"LockScope native library not found (searched: {searched})")


def is_installed() -> bool:
    return _installed_info is not None


def _bind_cdll(lib: Path) -> ctypes.CDLL:
    dll = ctypes.CDLL(str(lib))
    dll.lockscope_set_context.argtypes = [ctypes.c_char_p, ctypes.c_uint64]
    dll.lockscope_set_context.restype = None
    dll.lockscope_clear_context.argtypes = []
    dll.lockscope_clear_context.restype = None
    dll.lockscope_note_error.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p]
    dll.lockscope_note_error.restype = ctypes.c_int
    dll.lockscope_flush.argtypes = []
    dll.lockscope_flush.restype = None
    dll.lockscope_shutdown.argtypes = []
    dll.lockscope_shutdown.restype = None
    dll.lockscope_get_stats.argtypes = [ctypes.POINTER(_LsStatsStruct)]
    dll.lockscope_get_stats.restype = None
    return dll


def install(
    lib_path: Optional[str | Path] = None,
    *,
    make_default: bool = False,
    run_id: Optional[str] = None,
    trace_dir: Optional[str | Path] = None,
    mode: str = "record",
) -> dict[str, Any]:
    """Load liblockscope.so into host Python stdlib sqlite3 via a bootstrap :memory: connection."""
    global _installed_info, _cdll

    if sqlite3.sqlite_version_info < MIN_SQLITE_VERSION:
        raise RuntimeError(
            f"LockScope requires SQLite >= {'.'.join(map(str, MIN_SQLITE_VERSION))}, "
            f"found {sqlite3.sqlite_version}"
        )
    if not hasattr(sqlite3.Connection, "enable_load_extension"):
        raise RuntimeError(
            "Host Python sqlite3 module was compiled without enable_load_extension() support"
        )

    with _install_lock:
        if _installed_info is not None:
            return dict(_installed_info)

        lib = find_library(lib_path)

        # Configure environment before sqlite3_lockscope_init reads it
        if mode:
            os.environ["LOCKSCOPE_MODE"] = mode
        if trace_dir is not None:
            os.environ["LOCKSCOPE_DIR"] = str(Path(trace_dir).resolve())
        if run_id is not None:
            os.environ["LOCKSCOPE_RUN_ID"] = run_id
        if make_default:
            os.environ["LOCKSCOPE_DEFAULT_VFS"] = "1"
        else:
            os.environ.setdefault("LOCKSCOPE_DEFAULT_VFS", "0")

        boot = sqlite3.connect(":memory:")
        try:
            boot.enable_load_extension(True)
            boot.load_extension(str(lib))
            boot.enable_load_extension(False)
        finally:
            boot.close()

        _cdll = _bind_cdll(lib)
        _installed_info = {
            "lib_path": str(lib),
            "sqlite_version": sqlite3.sqlite_version,
            "default_vfs": make_default or os.environ.get("LOCKSCOPE_DEFAULT_VFS") == "1",
            "mode": os.environ.get("LOCKSCOPE_MODE", mode),
            "trace_dir": os.environ.get("LOCKSCOPE_DIR", ""),
            "run_id": os.environ.get("LOCKSCOPE_RUN_ID", ""),
        }
        return dict(_installed_info)


def _set_context(sql: str) -> None:
    if _cdll is not None:
        _cdll.lockscope_set_context(sql.encode("utf-8", errors="replace"), _next_token())


def _clear_context() -> None:
    if _cdll is not None:
        _cdll.lockscope_clear_context()


def _note_error(exc: sqlite3.Error) -> None:
    if _cdll is None:
        return
    rc = int(getattr(exc, "sqlite_errorcode", 1))
    name = getattr(exc, "sqlite_errorname", "")
    msg = f"{name}: {exc}" if name else str(exc)
    _cdll.lockscope_note_error(None, rc, msg.encode("utf-8", errors="replace")[:95])


def flush() -> None:
    """Flush pending events from the LockScope ring buffer to JSONL."""
    if _cdll is not None:
        _cdll.lockscope_flush()


def shutdown() -> None:
    """Cleanly flush and shut down the LockScope recorder for this process."""
    if _cdll is not None:
        _cdll.lockscope_shutdown()


def get_stats() -> dict[str, int]:
    """Query current LockScope recorder counters."""
    if _cdll is None:
        return {}
    st = _LsStatsStruct()
    _cdll.lockscope_get_stats(ctypes.byref(st))
    return {
        "events_emitted": int(st.events_emitted),
        "events_dropped": int(st.events_dropped),
        "dropped_lock": int(st.dropped_lock),
        "dropped_ctx": int(st.dropped_ctx),
        "dropped_info": int(st.dropped_info),
        "flushes": int(st.flushes),
        "max_ring_fill": int(st.max_ring_fill),
        "ring_cells": int(st.ring_cells),
    }


class LockScopeCursor:
    """sqlite3.Cursor wrapper pushing exact SQL context (ctx_level=E) and recording app_error."""

    def __init__(self, cursor: sqlite3.Cursor) -> None:
        self._cursor = cursor

    def execute(self, sql: str, parameters: Any = ()) -> "LockScopeCursor":
        _set_context(sql)
        try:
            if parameters:
                self._cursor.execute(sql, parameters)
            else:
                self._cursor.execute(sql)
            return self
        except sqlite3.Error as exc:
            _note_error(exc)
            raise
        finally:
            _clear_context()

    def executemany(self, sql: str, seq_of_parameters: Iterable[Any]) -> "LockScopeCursor":
        _set_context(sql)
        try:
            self._cursor.executemany(sql, seq_of_parameters)
            return self
        except sqlite3.Error as exc:
            _note_error(exc)
            raise
        finally:
            _clear_context()

    def executescript(self, sql_script: str) -> "LockScopeCursor":
        _set_context(sql_script)
        try:
            self._cursor.executescript(sql_script)
            return self
        except sqlite3.Error as exc:
            _note_error(exc)
            raise
        finally:
            _clear_context()

    def fetchone(self) -> Any:
        return self._cursor.fetchone()

    def fetchmany(self, size: Optional[int] = None) -> list[Any]:
        if size is None:
            return self._cursor.fetchmany()
        return self._cursor.fetchmany(size)

    def fetchall(self) -> list[Any]:
        return self._cursor.fetchall()

    def close(self) -> None:
        self._cursor.close()

    def __enter__(self) -> "LockScopeCursor":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def __iter__(self) -> Any:
        return iter(self._cursor)

    def __next__(self) -> Any:
        return next(self._cursor)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._cursor, name)


class LockScopeConnection:
    """sqlite3.Connection wrapper with conn_id, tag, note, exact SQL context, and error capture."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._conn_id: Optional[int] = None

    @property
    def raw_connection(self) -> sqlite3.Connection:
        return self._conn

    @property
    def conn_id(self) -> int:
        if self._conn_id is None:
            row = self._conn.execute("SELECT lockscope_conn_id()").fetchone()
            self._conn_id = int(row[0]) if row else 0
        return self._conn_id

    def tag(self, name: str) -> None:
        self._conn.execute("SELECT lockscope_tag(?)", (name,)).fetchone()

    def note(self, text: str) -> None:
        self._conn.execute("SELECT lockscope_note(?)", (text,)).fetchone()

    def cursor(self, *args: Any, **kwargs: Any) -> LockScopeCursor:
        return LockScopeCursor(self._conn.cursor(*args, **kwargs))

    def execute(self, sql: str, parameters: Any = ()) -> LockScopeCursor:
        cur = self.cursor()
        return cur.execute(sql, parameters)

    def executemany(self, sql: str, seq_of_parameters: Iterable[Any]) -> LockScopeCursor:
        cur = self.cursor()
        return cur.executemany(sql, seq_of_parameters)

    def executescript(self, sql_script: str) -> LockScopeCursor:
        cur = self.cursor()
        return cur.executescript(sql_script)

    def commit(self) -> None:
        _set_context("COMMIT")
        try:
            self._conn.commit()
        except sqlite3.Error as exc:
            _note_error(exc)
            raise
        finally:
            _clear_context()

    def rollback(self) -> None:
        _set_context("ROLLBACK")
        try:
            self._conn.rollback()
        except sqlite3.Error as exc:
            _note_error(exc)
            raise
        finally:
            _clear_context()

    def set_trace_callback(self, trace_callback: Any) -> None:
        if trace_callback is not None:
            warnings.warn(
                "Replacing sqlite3.Connection.set_trace_callback overrides LockScope's C-side "
                "sqlite3_trace_v2 hook and degrades statement tracking (ctx_level falls back to N "
                "for untracked calls); LockScopeConnection wrapper-level ctx_level=E remains active.",
                UserWarning,
                stacklevel=2,
            )
        self._conn.set_trace_callback(trace_callback)

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "LockScopeConnection":
        self._conn.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        if exc_type is not None and isinstance(exc_val, sqlite3.Error):
            _note_error(exc_val)
        return self._conn.__exit__(exc_type, exc_val, exc_tb)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)


def _build_vfs_uri(database: str | Path, vfs: str) -> str:
    raw = str(database)
    if raw.startswith("file:"):
        sep = "&" if "?" in raw else "?"
        return f"{raw}{sep}vfs={quote(vfs)}"
    uri = Path(raw).resolve().as_uri()
    return f"{uri}?vfs={quote(vfs)}"


def connect(
    database: str | Path,
    *,
    tag: Optional[str] = None,
    timeout: float = 5.0,
    vfs: Optional[str] = "lockscope",
    **kwargs: Any,
) -> LockScopeConnection:
    """Open a SQLite connection instrumented by LockScope."""
    if not is_installed():
        install()

    db_str = str(database)
    use_uri = kwargs.pop("uri", False)
    if db_str != ":memory:" and vfs:
        db_str = _build_vfs_uri(db_str, vfs)
        use_uri = True

    raw_conn = sqlite3.connect(db_str, timeout=timeout, uri=use_uri, **kwargs)
    wrapped = LockScopeConnection(raw_conn)
    if tag is not None:
        wrapped.tag(tag)
    return wrapped
