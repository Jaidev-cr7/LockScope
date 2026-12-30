"""Ground-truth scenario harness core (T3-H1).

Design invariants:
- Synchronization across processes uses OS pipes ONLY (never SQLite), so the
  harness cannot contaminate database lock state.
- Ground-truth timestamps use independent ``time.monotonic_ns()`` (Linux
  CLOCK_MONOTONIC), matching LockScope's event clock without sharing shim state.
- Every record written by ``GroundTruthLogger`` conforms to ``schema/gt.schema.json``
  (``lockscope.gt/1``).
"""

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

GT_SCHEMA_VERSION = 1
GT_VALID_TYPES = frozenset({
    "gt_run",
    "gt_worker",
    "gt_step",
    "gt_expect_wait",
    "gt_expect_none",
})
GT_REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {
    "gt_run": ("scenario", "variant", "seed", "db_path", "journal_mode"),
    "gt_worker": ("worker", "pid", "role", "conn_label"),
    "gt_step": ("worker", "op"),
    "gt_expect_wait": (
        "victim",
        "blockers",
        "blocker_kind",
        "cause",
        "min_wait_ms",
        "severity_expected",
    ),
    "gt_expect_none": ("reason",),
}


def validate_gt_record(rec: dict[str, Any]) -> None:
    """Validate a ground-truth record against ``schema/gt.schema.json``."""
    if not isinstance(rec, dict):
        raise ValueError("GT record must be a dict")
    if rec.get("v") != GT_SCHEMA_VERSION:
        raise ValueError(f"GT record 'v' must be {GT_SCHEMA_VERSION}, got {rec.get('v')!r}")
    t = rec.get("t")
    if t not in GT_VALID_TYPES:
        raise ValueError(f"Invalid GT record type: {t!r}")
    ts = rec.get("ts")
    if not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
        raise ValueError(f"GT record 'ts' must be a non-negative int, got {ts!r}")
    for key in GT_REQUIRED_FIELDS[t]:
        if key not in rec:
            raise ValueError(f"GT record {t!r} missing required field {key!r}")


class GroundTruthLogger:
    """Thread-safe JSONL writer for ``ground_truth.jsonl`` (``lockscope.gt/1``)."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._fh = self.path.open("a", encoding="utf-8", buffering=1)

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.flush()
                self._fh.close()

    def __enter__(self) -> GroundTruthLogger:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def emit(self, rec_type: str, ts: int | None = None, **fields: Any) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "v": GT_SCHEMA_VERSION,
            "t": rec_type,
            "ts": time.monotonic_ns() if ts is None else ts,
            **fields,
        }
        validate_gt_record(rec)
        line = json.dumps(rec, separators=(",", ":")) + "\n"
        with self._lock:
            self._fh.write(line)
            self._fh.flush()
        return rec

    def log_run(
        self,
        *,
        scenario: str,
        variant: str,
        seed: int,
        db_path: str | os.PathLike[str],
        journal_mode: str,
        expected: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        if expected is not None:
            extra["expected"] = expected
        return self.emit(
            "gt_run",
            scenario=scenario,
            variant=variant,
            seed=seed,
            db_path=str(db_path),
            journal_mode=journal_mode,
            **extra,
        )

    def log_worker(
        self,
        *,
        worker: str,
        pid: int,
        role: str,
        conn_label: str,
        tid: int | None = None,
    ) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        if tid is not None:
            extra["tid"] = tid
        return self.emit(
            "gt_worker",
            worker=worker,
            pid=pid,
            role=role,
            conn_label=conn_label,
            **extra,
        )

    def log_step(
        self,
        *,
        worker: str,
        op: str,
        ts: int | None = None,
        te: int | None = None,
        sql: str | None = None,
    ) -> dict[str, Any]:
        extra: dict[str, Any] = {}
        if te is not None:
            extra["te"] = te
        if sql is not None:
            extra["sql"] = sql
        return self.emit("gt_step", ts=ts, worker=worker, op=op, **extra)

    def log_expect_wait(
        self,
        *,
        victim: str,
        blockers: list[str],
        blocker_kind: str,
        cause: str,
        min_wait_ms: int | float,
        severity_expected: str,
    ) -> dict[str, Any]:
        return self.emit(
            "gt_expect_wait",
            victim=victim,
            blockers=list(blockers),
            blocker_kind=blocker_kind,
            cause=cause,
            min_wait_ms=min_wait_ms,
            severity_expected=severity_expected,
        )

    def log_expect_none(self, *, reason: str) -> dict[str, Any]:
        return self.emit("gt_expect_none", reason=reason)


class EventPipe:
    """Line-oriented JSON message channel over an OS pipe (no SQLite involvement).

    Can be shared across ``fork()`` or passed via inheritable FDs to child processes.
    """

    def __init__(self, r_fd: int | None = None, w_fd: int | None = None) -> None:
        if r_fd is None and w_fd is None:
            r_fd, w_fd = os.pipe()
        self.r_fd = r_fd
        self.w_fd = w_fd
        self._r_buf = b""

    def send(self, msg: dict[str, Any] | str) -> None:
        if self.w_fd is None:
            raise RuntimeError("Write end of EventPipe is closed")
        payload = (
            msg if isinstance(msg, str) else json.dumps(msg, separators=(",", ":"))
        ).encode("utf-8") + b"\n"
        view = memoryview(payload)
        sent = 0
        while sent < len(payload):
            n = os.write(self.w_fd, view[sent:])
            if n <= 0:
                raise BrokenPipeError("EventPipe write returned 0")
            sent += n

    def recv(self, timeout_s: float = 10.0) -> Any:
        if self.r_fd is None:
            raise RuntimeError("Read end of EventPipe is closed")
        import select

        deadline = time.monotonic() + timeout_s
        while b"\n" not in self._r_buf:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"EventPipe recv timed out after {timeout_s}s")
            ready, _, _ = select.select([self.r_fd], [], [], rem)
            if not ready:
                raise TimeoutError(f"EventPipe recv timed out after {timeout_s}s")
            chunk = os.read(self.r_fd, 4096)
            if not chunk:
                raise EOFError("EventPipe reached EOF")
            self._r_buf += chunk
        line, self._r_buf = self._r_buf.split(b"\n", 1)
        text = line.decode("utf-8")
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text

    def close_read(self) -> None:
        if self.r_fd is not None:
            os.close(self.r_fd)
            self.r_fd = None

    def close_write(self) -> None:
        if self.w_fd is not None:
            os.close(self.w_fd)
            self.w_fd = None

    def close(self) -> None:
        self.close_read()
        self.close_write()


class PipeBarrier:
    """Coordinator-mediated N-party barrier over OS pipes (fork/subprocess safe).

    Each participant receives an index ``0..parties-1`` and calls ``wait(idx)``;
    or in a coordinator pattern, participants signal ``arrive(idx)`` and block on
    ``await_release(idx)`` while the coordinator calls ``release_all()``.
    """

    def __init__(self, parties: int) -> None:
        if parties < 1:
            raise ValueError("parties must be >= 1")
        self.parties = parties
        self._to_coord = [EventPipe() for _ in range(parties)]
        self._from_coord = [EventPipe() for _ in range(parties)]

    def arrive_and_wait(self, idx: int, token: str = "go", timeout_s: float = 10.0) -> Any:
        """Called by worker ``idx`` to signal arrival and wait for coordinator release."""
        self._to_coord[idx].send({"party": idx, "event": "arrived", "token": token})
        return self._from_coord[idx].recv(timeout_s=timeout_s)

    def wait_all_arrived(self, timeout_s: float = 10.0) -> list[Any]:
        """Called by coordinator to wait until all ``parties`` have arrived."""
        return [p.recv(timeout_s=timeout_s) for p in self._to_coord]

    def release_all(self, token: str = "go") -> None:
        """Called by coordinator to release all waiting parties simultaneously."""
        for p in self._from_coord:
            p.send({"event": "release", "token": token})

    def coordinate_round(self, token: str = "go", timeout_s: float = 10.0) -> list[Any]:
        """Coordinator helper: wait for all parties, then release them all."""
        arrived = self.wait_all_arrived(timeout_s=timeout_s)
        self.release_all(token=token)
        return arrived

    def close(self) -> None:
        for p in self._to_coord:
            p.close()
        for p in self._from_coord:
            p.close()


@dataclass
class WorkerSpec:
    """Specification for launching a scenario worker subprocess."""

    name: str
    cmd: list[str]
    instrumented: bool = True
    extra_env: dict[str, str] = field(default_factory=dict)


class RunContext:
    """Manages a single scenario run directory, DB path, GT logger, and workers."""

    def __init__(
        self,
        *,
        run_id: str,
        base_dir: str | os.PathLike[str] | None = None,
        seed: int = 0,
        lib_path: str | os.PathLike[str] | None = None,
    ) -> None:
        root = Path(base_dir or os.environ.get("LOCKSCOPE_DIR", "/tmp/lockscope_runs"))
        self.run_id = run_id
        self.seed = seed
        self.rng = random.Random(seed)
        self.run_dir = root / run_id
        self.trace_dir = self.run_dir / "traces"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.trace_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.run_dir / "test.db"
        self.gt_path = self.run_dir / "ground_truth.jsonl"
        self.lib_path = (
            Path(lib_path)
            if lib_path is not None
            else Path(__file__).resolve().parent.parent / "build" / "liblockscope.so"
        )
        self.gt = GroundTruthLogger(self.gt_path)
        self._procs: list[subprocess.Popen[str]] = []

    def worker_env(self, *, instrumented: bool = True, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = os.environ.copy()
        env["LOCKSCOPE_RUN_ID"] = self.run_id
        env["LOCKSCOPE_SEED"] = str(self.seed)
        if instrumented:
            env["LOCKSCOPE_DIR"] = str(self.trace_dir)
            env["LOCKSCOPE_MODE"] = env.get("LOCKSCOPE_MODE", "record")
            env["LOCKSCOPE_LIB"] = str(self.lib_path)
        else:
            env.pop("LOCKSCOPE_DIR", None)
            env["LOCKSCOPE_MODE"] = "off"
        if extra:
            env.update(extra)
        return env

    def launch_worker(
        self,
        spec: WorkerSpec,
        *,
        pass_fds: tuple[int, ...] = (),
    ) -> subprocess.Popen[str]:
        env = self.worker_env(instrumented=spec.instrumented, extra=spec.extra_env)
        proc = subprocess.Popen(
            spec.cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            pass_fds=pass_fds,
        )
        self._procs.append(proc)
        return proc

    def wait_all(self, timeout_s: float = 30.0) -> list[tuple[int, str, str]]:
        results: list[tuple[int, str, str]] = []
        for proc in self._procs:
            out, err = proc.communicate(timeout=timeout_s)
            results.append((proc.returncode, out, err))
        self._procs.clear()
        return results

    def cleanup_procs(self) -> None:
        for proc in self._procs:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        self._procs.clear()

    def close(self) -> None:
        self.cleanup_procs()
        self.gt.close()

    def __enter__(self) -> RunContext:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
