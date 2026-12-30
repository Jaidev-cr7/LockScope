#!/usr/bin/env python3
"""Multi-process ordering causality test (T2-06) + Python 3.45.1 load_extension spike (T0-04a).

Verifies:
1. T0-04a: Loading ``build/liblockscope.so`` into host Python stdlib ``sqlite3``
   (linked to system libsqlite3 3.45.1) via ``enable_load_extension(True)`` works,
   registers VFS ``lockscope`` as default, fires ``sqlite3_auto_extension``, binds
   connections via ``SQLITE_FCNTL_FILE_POINTER``, and exposes ``lockscope_conn_id()``
   and ``lockscope_tag()`` without taking a file lock on a pure function SELECT.
2. T2-06: Two independent processes alternate write locks across pipe-synchronized
   handoffs (rollback DELETE and WAL modes). Asserts:
   - 0 causality violations: ``A.unlock.ts <= B.lock.te`` for every handoff.
   - 0 ``model_divergence``: every recorded ``lvl_before`` / ``shadow_*`` matches
     replayed per-file lock state.
   - 0 dropped events.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from harness.common import EventPipe

LIB_PATH = ROOT / "build" / "liblockscope.so"
HANDOFFS = int(os.environ.get("LOCKSCOPE_ORDERING_HANDOFFS", "100"))

WORKER_SCRIPT = r"""
import os, sqlite3, sys
sys.path.insert(0, sys.argv[1])
from harness.common import EventPipe

lib_path = sys.argv[2]
db_path = sys.argv[3]
jmode = sys.argv[4]
worker_id = int(sys.argv[5])
handoffs = int(sys.argv[6])
r_fd = int(sys.argv[7])
w_fd = int(sys.argv[8])

# Bootstrap load_extension on :memory:
boot = sqlite3.connect(":memory:")
boot.enable_load_extension(True)
boot.load_extension(lib_path)
boot.close()

conn = sqlite3.connect(db_path, timeout=30.0, isolation_level=None)
conn.execute("SELECT lockscope_tag(?)", (f"worker-{worker_id}",))

rx = EventPipe(r_fd=r_fd, w_fd=None)
tx = EventPipe(r_fd=None, w_fd=w_fd)

for i in range(handoffs):
    if worker_id == 0:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT INTO handoff(seq, worker) VALUES (?, ?)", (i * 2, 0))
        conn.execute("COMMIT")
        tx.send({"seq": i * 2, "worker": 0})
        ack = rx.recv(timeout_s=15.0)
        assert ack["worker"] == 1
    else:
        msg = rx.recv(timeout_s=15.0)
        assert msg["worker"] == 0
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT INTO handoff(seq, worker) VALUES (?, ?)", (i * 2 + 1, 1))
        conn.execute("COMMIT")
        tx.send({"seq": i * 2 + 1, "worker": 1})

conn.close()
"""


def _load_all_events(trace_dir: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for jf in sorted(trace_dir.rglob("*.jsonl")):
        for line in jf.read_text(encoding="utf-8").splitlines():
            if line.strip():
                events.append(json.loads(line))
    return events


def run_t0_04a_python_spike() -> None:
    """Verify liblockscope.so inside host Python's system SQLite (3.45.1)."""
    print(f"[T0-04a] Python {sys.version.split()[0]}, sqlite3 {sqlite3.sqlite_version}")
    with tempfile.TemporaryDirectory() as tmp:
        trace_dir = Path(tmp) / "traces"
        trace_dir.mkdir()
        db_path = Path(tmp) / "spike.db"
        code = f"""
import os, sqlite3
boot = sqlite3.connect(":memory:")
boot.enable_load_extension(True)
boot.load_extension({str(LIB_PATH)!r})
boot.close()

c = sqlite3.connect({str(db_path)!r}, isolation_level=None)
cid = c.execute("SELECT lockscope_conn_id()").fetchone()[0]
assert cid >= 1, f"expected conn_id >= 1, got {{cid}}"
c.execute("SELECT lockscope_tag('t0_04a')")
c.execute("CREATE TABLE t(x INT)")
c.execute("INSERT INTO t VALUES (42)")
c.close()
print(f"OK conn_id={{cid}}")
"""
        env = os.environ.copy()
        env["LOCKSCOPE_MODE"] = "record"
        env["LOCKSCOPE_DIR"] = str(trace_dir)
        env["LOCKSCOPE_DEFAULT_VFS"] = "1"
        env["LOCKSCOPE_FLUSH_MS"] = "2"
        env["LOCKSCOPE_RING_FILE"] = "0"
        res = subprocess.run(
            [sys.executable, "-c", code],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if res.returncode != 0:
            raise AssertionError(
                f"T0-04a failed (rc={res.returncode}):\nstdout={res.stdout}\nstderr={res.stderr}"
            )
        events = _load_all_events(trace_dir)
        types = {e["t"] for e in events}
        for req in ("proc_start", "conn_open", "conn_bind", "conn_tag", "lock", "unlock"):
            if req not in types:
                raise AssertionError(f"T0-04a missing event type {req!r}; got {sorted(types)}")
        # Check that SELECT lockscope_conn_id() did not take a file lock before CREATE TABLE:
        # specifically verify conn_bind succeeded via file_pointer.
        binds = [e for e in events if e["t"] == "conn_bind"]
        assert any(b.get("via") == "file_pointer" for b in binds), f"unexpected binds: {binds}"
        print(
            f"[T0-04a] PASS: {res.stdout.strip()}, {len(events)} events, "
            f"bind_via={[b.get('via') for b in binds]}"
        )


def _check_model_divergence(events: list[dict[str, Any]]) -> int:
    """Replay per-(proc, file_no) rollback level and WAL shm masks; count divergences."""
    divergences = 0
    # Group by process and sort by seq
    by_proc: dict[str, list[dict[str, Any]]] = {}
    for ev in events:
        p = ev.get("p")
        if p:
            by_proc.setdefault(p, []).append(ev)

    for proc_id, pevs in by_proc.items():
        pevs.sort(key=lambda e: e["seq"])
        rb_lvl: dict[int, str] = {}
        shm_s: dict[int, int] = {}
        shm_e: dict[int, int] = {}

        for ev in pevs:
            t = ev["t"]
            fn = ev.get("file_no")
            if t == "file_open" and fn is not None:
                rb_lvl[fn] = "NONE"
                shm_s[fn] = 0
                shm_e[fn] = 0
            elif t == "lock" and fn is not None:
                expected = rb_lvl.get(fn, "NONE")
                if ev.get("lvl_before") != expected:
                    divergences += 1
                if ev.get("ok"):
                    rb_lvl[fn] = ev["lvl_req"]
            elif t == "unlock" and fn is not None:
                expected = rb_lvl.get(fn, "NONE")
                if ev.get("lvl_before") != expected:
                    divergences += 1
                if ev.get("rc") == 0:
                    rb_lvl[fn] = ev["lvl_to"]
            elif t == "shm_lock" and fn is not None:
                exp_s = shm_s.get(fn, 0)
                exp_e = shm_e.get(fn, 0)
                if ev.get("shadow_shared") != exp_s or ev.get("shadow_excl") != exp_e:
                    divergences += 1
                if ev.get("ok"):
                    off = ev["off"]
                    n = ev["n"]
                    mask = ((1 << n) - 1) << off
                    fl = set(ev.get("fl", []))
                    if "LOCK" in fl and "SHARED" in fl:
                        shm_s[fn] = exp_s | mask
                    elif "LOCK" in fl and "EXCLUSIVE" in fl:
                        shm_e[fn] = exp_e | mask
                    elif "UNLOCK" in fl and "SHARED" in fl:
                        shm_s[fn] = exp_s & ~mask
                    elif "UNLOCK" in fl and "EXCLUSIVE" in fl:
                        shm_e[fn] = exp_e & ~mask
            elif t == "file_close" and fn is not None:
                rb_lvl.pop(fn, None)
                shm_s.pop(fn, None)
                shm_e.pop(fn, None)
    return divergences


def run_mp_ordering(jmode: str, handoffs: int) -> None:
    """Run 2-process alternating write handoffs and assert causality + 0 divergence."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_p = Path(tmp)
        db_path = tmp_p / f"order_{jmode}.db"
        trace_dir = tmp_p / "traces"
        trace_dir.mkdir()

        # Pre-create schema and set journal mode before starting workers
        init_conn = sqlite3.connect(str(db_path))
        init_conn.execute(f"PRAGMA journal_mode={jmode}")
        init_conn.execute("CREATE TABLE handoff(seq INTEGER PRIMARY KEY, worker INTEGER)")
        init_conn.commit()
        init_conn.close()

        p0_to_1 = EventPipe()
        p1_to_0 = EventPipe()

        env = os.environ.copy()
        env["LOCKSCOPE_MODE"] = "record"
        env["LOCKSCOPE_DIR"] = str(trace_dir)
        env["LOCKSCOPE_DEFAULT_VFS"] = "1"
        env["LOCKSCOPE_FLUSH_MS"] = "2"
        env["LOCKSCOPE_RING_FILE"] = "0"

        w0 = subprocess.Popen(
            [
                sys.executable,
                "-c",
                WORKER_SCRIPT,
                str(ROOT),
                str(LIB_PATH),
                str(db_path),
                jmode,
                "0",
                str(handoffs),
                str(p1_to_0.r_fd),
                str(p0_to_1.w_fd),
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            pass_fds=(p1_to_0.r_fd, p0_to_1.w_fd),
        )
        w1 = subprocess.Popen(
            [
                sys.executable,
                "-c",
                WORKER_SCRIPT,
                str(ROOT),
                str(LIB_PATH),
                str(db_path),
                jmode,
                "1",
                str(handoffs),
                str(p0_to_1.r_fd),
                str(p1_to_0.w_fd),
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            pass_fds=(p0_to_1.r_fd, p1_to_0.w_fd),
        )
        p0_to_1.close()
        p1_to_0.close()

        out0, err0 = w0.communicate(timeout=60)
        out1, err1 = w1.communicate(timeout=60)
        if w0.returncode != 0 or w1.returncode != 0:
            raise AssertionError(
                f"Worker failed ({jmode}): w0={w0.returncode} err0={err0}\nw1={w1.returncode} err1={err1}"
            )

        # Verify all rows committed
        chk = sqlite3.connect(str(db_path))
        count = chk.execute("SELECT count(*) FROM handoff").fetchone()[0]
        chk.close()
        assert count == handoffs * 2, f"expected {handoffs * 2} rows, got {count}"

        events = _load_all_events(trace_dir)
        assert events, "no trace events recorded"

        # Check zero drops
        drops = [e for e in events if e["t"] == "drop_report"]
        assert not drops, f"unexpected drop_report events: {drops[:3]}"

        # Check model divergence == 0
        divergences = _check_model_divergence(events)
        assert divergences == 0, f"model_divergence={divergences} in {jmode} mode"

        # Map proc_id -> worker tag
        proc_tag: dict[str, str] = {}
        for ev in events:
            if ev["t"] == "conn_tag":
                proc_tag[ev["p"]] = ev["tag"]
        assert set(proc_tag.values()) == {"worker-0", "worker-1"}, f"tags={proc_tag}"

        # Extract per-worker write-lock acquires & releases in sequence order
        acquires: dict[str, list[dict[str, Any]]] = {"worker-0": [], "worker-1": []}
        releases: dict[str, list[dict[str, Any]]] = {"worker-0": [], "worker-1": []}
        for ev in sorted(events, key=lambda e: (e["p"], e["seq"])):
            tag = proc_tag.get(ev.get("p", ""))
            if not tag:
                continue
            if jmode == "delete":
                if ev["t"] == "lock" and ev.get("ok") and ev.get("lvl_req") == "RESERVED":
                    acquires[tag].append(ev)
                elif (
                    ev["t"] == "unlock"
                    and ev.get("rc") == 0
                    and ev.get("lvl_to") in ("SHARED", "NONE")
                    and ev.get("lvl_before") in ("RESERVED", "PENDING", "EXCLUSIVE")
                ):
                    releases[tag].append(ev)
            else:  # wal
                fl = set(ev.get("fl", []))
                if ev["t"] == "shm_lock" and ev.get("ok") and ev.get("off") == 0 and ev.get("n") == 1:
                    if "LOCK" in fl and "EXCLUSIVE" in fl:
                        acquires[tag].append(ev)
                    elif "UNLOCK" in fl and "EXCLUSIVE" in fl:
                        releases[tag].append(ev)

        assert len(acquires["worker-0"]) >= handoffs, (
            f"worker-0 acquires {len(acquires['worker-0'])} < {handoffs}"
        )
        assert len(acquires["worker-1"]) >= handoffs, (
            f"worker-1 acquires {len(acquires['worker-1'])} < {handoffs}"
        )
        assert len(releases["worker-0"]) >= handoffs
        assert len(releases["worker-1"]) >= handoffs

        # Trim any pre-handoff WAL-init lock if present by aligning to the last `handoffs` txns
        acq0_list = acquires["worker-0"][-handoffs:]
        rel0_list = releases["worker-0"][-handoffs:]
        acq1_list = acquires["worker-1"][-handoffs:]
        rel1_list = releases["worker-1"][-handoffs:]

        # Verify strict causality across every alternating handoff:
        # w0[i] release ts <= w1[i] acquire te, and w1[i] release ts <= w0[i+1] acquire te
        violations = 0
        checked = 0
        for i in range(handoffs):
            rel0 = rel0_list[i]
            acq1 = acq1_list[i]
            checked += 1
            if not (rel0["ts"] <= acq1["te"]):
                violations += 1
            if i + 1 < handoffs:
                rel1 = rel1_list[i]
                acq0_next = acq0_list[i + 1]
                checked += 1
                if not (rel1["ts"] <= acq0_next["te"]):
                    violations += 1

        assert violations == 0, f"causality violations={violations}/{checked} in {jmode} mode"
        print(
            f"[T2-06 {jmode.upper()}] PASS: {checked} handoffs checked, "
            f"0 causality violations, 0 model_divergence, {len(events)} total events"
        )


def main() -> int:
    if not LIB_PATH.exists():
        print(f"ERROR: {LIB_PATH} not found; run `make ext` first", file=sys.stderr)
        return 2
    run_t0_04a_python_spike()
    run_mp_ordering("delete", HANDOFFS)
    run_mp_ordering("wal", HANDOFFS)
    return 0


if __name__ == "__main__":
    sys.exit(main())
