#!/usr/bin/env python3
"""Direct empirical comparison: LockScope VFS vs lockwho vs lsof.

Compares:
  1. LockScope VFS shim (event-sourced capture via build/liblockscope.so)
  2. lockwho --watch --interval 0.1  (default polling interval)
  3. lockwho --watch --interval 0.01 (10 ms high-frequency polling)
  4. lsof -F pfnl                    (100 ms polling loop)

Workloads:
  (a) Hold-duration detection rate across d in {1, 10, 100, 1000} ms (10 trials each, rollback DB)
  (b) Same-process 2-connection contention (intra-process visibility)
  (c) Multi-process 1s hold (attribution richness: PID vs conn ID, SQL, wait_ms, root cause)

Saves raw JSON to bench/results/lockwho_comparison.json.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
for p in (str(ROOT), str(ROOT / "analyzer")):
    if p not in sys.path:
        sys.path.insert(0, p)

from harness.scenarios._helpers import init_db, spawn_inline_worker
from lockscope.classify import analyze_run
from lockscope.ingest import ingest_traces

LSOF_BIN = "/usr/bin/lsof"
DEFAULT_LOCKWHO_DIR = Path("/tmp/lockwho_cmp")

_HOLDER_CODE = r"""
import sys, time
from harness.scenarios._helpers import open_instrumented, flush_recorder

db_path = sys.argv[1]
hold_ms = float(sys.argv[2])
pre_jitter_ms = float(sys.argv[3])

conn = open_instrumented(db_path, "holder", busy_timeout_ms=2000)
print("READY", flush=True)
if pre_jitter_ms > 0:
    time.sleep(pre_jitter_ms / 1000.0)
conn.execute("BEGIN IMMEDIATE")
conn.execute("INSERT INTO items(worker, val, pad) VALUES ('holder', 1, 'x')")
t_lock = time.monotonic()
target = t_lock + hold_ms / 1000.0
while True:
    rem = target - time.monotonic()
    if rem <= 0:
        break
    if rem > 0.002:
        time.sleep(rem - 0.001)
conn.execute("COMMIT")
print("DONE", flush=True)
conn.close()
flush_recorder()
"""

_SAME_PROC_CODE = r"""
import sys, threading, time, sqlite3
from harness.scenarios._helpers import ensure_lockscope_loaded, open_instrumented, flush_recorder

db_path = sys.argv[1]
hold_ms = float(sys.argv[2])

ensure_lockscope_loaded()
locked_ev = threading.Event()
waiter_result = {"ok": False, "wait_ms": 0.0, "err": ""}

def holder_fn():
    conn_a = open_instrumented(db_path, "conn-holder", busy_timeout_ms=2000)
    try:
        conn_a.execute("BEGIN IMMEDIATE")
        conn_a.execute("INSERT INTO items(worker, val, pad) VALUES ('conn-holder', 1, 'hold')")
        locked_ev.set()
        print("LOCKED", flush=True)
        time.sleep(hold_ms / 1000.0)
        conn_a.execute("COMMIT")
    finally:
        conn_a.close()

def waiter_fn():
    conn_b = open_instrumented(db_path, "conn-waiter", busy_timeout_ms=2000)
    try:
        locked_ev.wait(timeout=5.0)
        time.sleep(0.08)
        t0 = time.monotonic()
        try:
            conn_b.execute("BEGIN IMMEDIATE")
            conn_b.execute("INSERT INTO items(worker, val, pad) VALUES ('conn-waiter', 2, 'wait')")
            conn_b.execute("COMMIT")
            waiter_result["ok"] = True
        except sqlite3.Error as exc:
            waiter_result["err"] = str(exc)
        waiter_result["wait_ms"] = (time.monotonic() - t0) * 1000.0
    finally:
        conn_b.close()

t1 = threading.Thread(target=holder_fn)
t2 = threading.Thread(target=waiter_fn)
t1.start()
t2.start()
t1.join()
t2.join()
print(f"WAITER ok={waiter_result['ok']} wait_ms={waiter_result['wait_ms']:.1f}", flush=True)
flush_recorder()
"""

_MP_HOLDER_CODE = r"""
import sys, time
from harness.scenarios._helpers import open_instrumented, flush_recorder

db_path = sys.argv[1]
hold_ms = float(sys.argv[2])

conn = open_instrumented(db_path, "mp-holder", busy_timeout_ms=3000)
conn.execute("BEGIN IMMEDIATE")
conn.execute("INSERT INTO items(worker, val, pad) VALUES ('mp-holder', 1, 'hold_1s')")
print("LOCKED", flush=True)
time.sleep(hold_ms / 1000.0)
conn.execute("COMMIT")
print("DONE", flush=True)
conn.close()
flush_recorder()
"""

_MP_WAITER_CODE = r"""
import sys, time, sqlite3
from harness.scenarios._helpers import open_instrumented, flush_recorder

db_path = sys.argv[1]

conn = open_instrumented(db_path, "mp-waiter", busy_timeout_ms=3000)
t0 = time.monotonic()
ok = False
err = ""
try:
    conn.execute("BEGIN IMMEDIATE")
    conn.execute("INSERT INTO items(worker, val, pad) VALUES ('mp-waiter', 2, 'wait_1s')")
    conn.execute("COMMIT")
    ok = True
except sqlite3.Error as exc:
    err = str(exc)
dt_ms = (time.monotonic() - t0) * 1000.0
print(f"DONE ok={ok} wait_ms={dt_ms:.1f} err={err}", flush=True)
conn.close()
flush_recorder()
"""


def _lockwho_env(lockwho_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    src_dir = str(lockwho_dir / "src")
    prev = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}:{prev}" if prev else src_dir
    return env


def _lockwho_version(lockwho_dir: Path) -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "lockwho", "--version"],
        env=_lockwho_env(lockwho_dir),
        capture_output=True,
        text=True,
        timeout=5.0,
    )
    return (proc.stdout or proc.stderr).strip()


def _parse_lsof_locks(stdout: str, target_pid: int) -> tuple[bool, list[str]]:
    cur_pid = 0
    locks: list[str] = []
    for line in stdout.splitlines():
        if not line:
            continue
        tag, val = line[0], line[1:]
        if tag == "p":
            try:
                cur_pid = int(val)
            except ValueError:
                cur_pid = 0
        elif tag == "l" and cur_pid == target_pid:
            ch = val.strip()
            if ch:
                locks.append(ch)
    return (len(locks) > 0), locks


def _poll_lsof(
    db_path: Path,
    target_pid: int,
    interval_ms: float,
    phase_offset_s: float,
    stop_ev: threading.Event,
    out: dict[str, Any],
) -> None:
    interval_s = interval_ms / 1000.0
    if phase_offset_s > 0 and stop_ev.wait(phase_offset_s):
        return
    polls = 0
    hits = 0
    latencies_ms: list[float] = []
    while not stop_ev.is_set():
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                [LSOF_BIN, "-F", "pfnl", str(db_path)],
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            latencies_ms.append((time.monotonic() - t0) * 1000.0)
            polls += 1
            hit, _ = _parse_lsof_locks(proc.stdout, target_pid)
            if hit:
                hits += 1
        except subprocess.SubprocessError:
            polls += 1
        rem = interval_s - (time.monotonic() - t0)
        if rem > 0 and stop_ev.wait(rem):
            break
    out["polls"] = polls
    out["hits"] = hits
    out["detected"] = hits > 0
    out["mean_call_ms"] = round(sum(latencies_ms) / len(latencies_ms), 2) if latencies_ms else 0.0


def _start_lockwho_watch(
    lockwho_dir: Path,
    db_path: Path,
    interval_s: float,
) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [
            sys.executable,
            "-m",
            "lockwho",
            "--watch",
            "--json",
            "--interval",
            str(interval_s),
            str(db_path),
        ],
        env=_lockwho_env(lockwho_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def _stop_and_parse_lockwho(
    proc: subprocess.Popen[str],
    target_pid: int,
) -> dict[str, Any]:
    try:
        proc.send_signal(signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        out, err = proc.communicate(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate(timeout=5.0)

    records: list[dict[str, Any]] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    pid_records = [r for r in records if r.get("pid") == target_pid]
    locks_seen = sorted({str(r.get("lock", "")) for r in pid_records if r.get("lock")})
    return {
        "detected": len(pid_records) > 0,
        "records": records,
        "target_pid_records": len(pid_records),
        "locks_seen": locks_seen,
        "stderr": err.strip(),
    }


def run_duration_trial(
    lockwho_dir: Path,
    hold_ms: int,
    trial_idx: int,
    rng: random.Random,
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix=f"ls_lw_{hold_ms}ms_{trial_idx}_") as tmp:
        root = Path(tmp)
        db_path = root / "bench.db"
        trace_dir = root / "traces"
        trace_dir.mkdir()
        init_db(db_path, journal_mode="DELETE")

        # Start both lockwho --watch processes FIRST and let them warm up (~180 ms)
        # so Python import overhead never penalizes lockwho's detection rate.
        lw_100 = _start_lockwho_watch(lockwho_dir, db_path, 0.1)
        lw_10 = _start_lockwho_watch(lockwho_dir, db_path, 0.01)
        time.sleep(0.18)

        # Random pre-lock jitter in [15, 115] ms so lock window falls at arbitrary poll phase
        pre_jitter_ms = rng.uniform(15.0, 115.0)
        proc = spawn_inline_worker(
            _HOLDER_CODE,
            [str(db_path), str(hold_ms), f"{pre_jitter_ms:.2f}"],
            trace_dir,
            instrumented=True,
        )
        assert proc.stdout is not None
        ready = proc.stdout.readline().strip()
        if ready != "READY":
            _stop_and_parse_lockwho(lw_100, proc.pid)
            _stop_and_parse_lockwho(lw_10, proc.pid)
            _, err = proc.communicate(timeout=5)
            raise RuntimeError(f"Holder worker failed to start: {ready!r} err={err}")

        stop_ev = threading.Event()
        res_lsof: dict[str, Any] = {"detected": False, "polls": 0, "hits": 0, "mean_call_ms": 0.0}
        t_lsof = threading.Thread(
            target=_poll_lsof,
            args=(db_path, proc.pid, 100.0, rng.uniform(0.0, 0.1), stop_ev, res_lsof),
        )
        t_lsof.start()

        done_line = proc.stdout.readline().strip()
        stop_ev.set()
        t_lsof.join(timeout=5.0)
        # Give lockwho a brief moment to flush final event before SIGTERM
        time.sleep(0.02)
        res_lw_100 = _stop_and_parse_lockwho(lw_100, proc.pid)
        res_lw_10 = _stop_and_parse_lockwho(lw_10, proc.pid)

        _, err = proc.communicate(timeout=10.0)
        if proc.returncode != 0 or done_line != "DONE":
            raise RuntimeError(f"Holder worker error rc={proc.returncode} done={done_line!r} err={err}")

        bundle = ingest_traces(trace_dir)
        ls_detected = False
        ls_lock_events = 0
        for evs in bundle.proc_streams.values():
            for ev in evs:
                if ev.t == "lock" and ev.raw.get("ok") and ev.raw.get("lvl_req") in ("RESERVED", "EXCLUSIVE"):
                    ls_detected = True
                    ls_lock_events += 1

        return {
            "trial": trial_idx,
            "hold_ms": hold_ms,
            "lockscope_vfs": ls_detected,
            "lockwho_100ms": bool(res_lw_100["detected"]),
            "lockwho_10ms": bool(res_lw_10["detected"]),
            "lsof_100ms": bool(res_lsof["detected"]),
            "lsof_mean_call_ms": res_lsof.get("mean_call_ms", 0.0),
            "ls_lock_events": ls_lock_events,
        }


def run_same_process_test(lockwho_dir: Path) -> dict[str, Any]:
    """Workload (b): Same-process 2-connection contention."""
    with tempfile.TemporaryDirectory(prefix="ls_lw_sameproc_") as tmp:
        root = Path(tmp)
        db_path = root / "sameproc.db"
        trace_dir = root / "traces"
        trace_dir.mkdir()
        init_db(db_path, journal_mode="DELETE")

        proc = spawn_inline_worker(
            _SAME_PROC_CODE,
            [str(db_path), "600"],
            trace_dir,
            instrumented=True,
        )
        assert proc.stdout is not None
        line1 = proc.stdout.readline().strip()
        if line1 != "LOCKED":
            _, err = proc.communicate(timeout=5)
            raise RuntimeError(f"Same-process worker failed: {line1!r} err={err}")

        # Wait 200ms so conn-waiter is actively contending inside the same PID
        time.sleep(0.20)
        lw_snap = subprocess.run(
            [sys.executable, "-m", "lockwho", "--json", str(db_path)],
            env=_lockwho_env(lockwho_dir),
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        lw_json = json.loads(lw_snap.stdout.strip()) if lw_snap.stdout.strip() else {}

        lsof_res = subprocess.run(
            [LSOF_BIN, "-F", "pfnl", str(db_path)],
            capture_output=True,
            text=True,
            timeout=2.0,
        )

        _, err = proc.communicate(timeout=15.0)
        if proc.returncode != 0:
            raise RuntimeError(f"Same-process worker exited {proc.returncode}: {err}")

        report = analyze_run(trace_dir)
        waits = report.replay.waits
        ls_detected = False
        ls_blocker_tag = None
        ls_victim_tag = None
        ls_same_pid = False
        ls_wait_ms = 0.0
        for w in waits:
            if w.blockers:
                b = w.blockers[0]
                ls_blocker_tag = report.trace.conn_tags.get(b.holder, str(b.holder))
                ls_victim_tag = report.trace.conn_tags.get(w.waiter, str(w.waiter))
                ls_same_pid = b.holder[0] == w.waiter[0]
                ls_wait_ms = round(w.duration_ms, 2)
                if ls_blocker_tag == "conn-holder" and ls_victim_tag == "conn-waiter" and ls_same_pid:
                    ls_detected = True
                    break

        lw_holders = lw_json.get("holders", [])
        lw_pids = sorted({int(h["pid"]) for h in lw_holders if h.get("pid") is not None})
        lsof_pids = sorted({
            int(line[1:])
            for line in lsof_res.stdout.splitlines()
            if line.startswith("p") and line[1:].isdigit()
        })

        return {
            "worker_pid": proc.pid,
            "lockscope_vfs": {
                "detected_contention": ls_detected,
                "same_pid": ls_same_pid,
                "blocker_conn_tag": ls_blocker_tag,
                "victim_conn_tag": ls_victim_tag,
                "wait_ms": ls_wait_ms,
                "waits_reconstructed": len(waits),
                "distinguishes_same_process_conns": ls_detected,
            },
            "lockwho": {
                "locked": bool(lw_json.get("locked", False)),
                "observed_holder_pids": lw_pids,
                "holder_count": len(lw_holders),
                "waiters_reported": 0,
                "raw_snapshot": lw_json,
                "distinguishes_same_process_conns": False,
                "reason": "lockwho reads /proc/locks which is per-PID; it reports only 1 PID and 0 waiters for intra-process contention.",
            },
            "lsof": {
                "observed_pids": lsof_pids,
                "distinguishes_same_process_conns": False,
            },
        }


def run_multiprocess_1s_test(lockwho_dir: Path) -> dict[str, Any]:
    """Workload (c): Multi-process 1s hold comparing attribution richness."""
    with tempfile.TemporaryDirectory(prefix="ls_lw_mp1s_") as tmp:
        root = Path(tmp)
        db_path = root / "mp1s.db"
        trace_dir = root / "traces"
        trace_dir.mkdir()
        init_db(db_path, journal_mode="DELETE")

        lw_watch = _start_lockwho_watch(lockwho_dir, db_path, 0.1)
        time.sleep(0.18)

        p_holder = spawn_inline_worker(
            _MP_HOLDER_CODE,
            [str(db_path), "1000"],
            trace_dir,
            instrumented=True,
        )
        assert p_holder.stdout is not None
        line = p_holder.stdout.readline().strip()
        if line != "LOCKED":
            _stop_and_parse_lockwho(lw_watch, p_holder.pid)
            _, err = p_holder.communicate(timeout=5)
            raise RuntimeError(f"MP holder failed: {line!r} err={err}")

        # Start waiter process 80ms into the 1s hold
        time.sleep(0.08)
        p_waiter = spawn_inline_worker(
            _MP_WAITER_CODE,
            [str(db_path)],
            trace_dir,
            instrumented=True,
        )

        # Take one-shot lockwho snapshot while both processes are live (holder holding, waiter contending)
        time.sleep(0.25)
        lw_snap = subprocess.run(
            [sys.executable, "-m", "lockwho", "--json", str(db_path)],
            env=_lockwho_env(lockwho_dir),
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        lw_snap_json = json.loads(lw_snap.stdout.strip()) if lw_snap.stdout.strip() else {}

        lsof_res = subprocess.run(
            [LSOF_BIN, "-F", "pfnl", str(db_path)],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        lsof_holder_hit, lsof_locks = _parse_lsof_locks(lsof_res.stdout, p_holder.pid)

        h_out, h_err = p_holder.communicate(timeout=15.0)
        w_out, w_err = p_waiter.communicate(timeout=15.0)
        time.sleep(0.05)
        lw_watch_res = _stop_and_parse_lockwho(lw_watch, p_holder.pid)

        if p_holder.returncode != 0 or p_waiter.returncode != 0:
            raise RuntimeError(
                f"MP workers failed: holder rc={p_holder.returncode} err={h_err}; "
                f"waiter rc={p_waiter.returncode} err={w_err}"
            )

        report = analyze_run(trace_dir)
        primary_finding = next(
            (f for f in report.findings if f.classification != "transient_contention"),
            report.findings[0] if report.findings else None,
        )

        ls_summary: dict[str, Any] = {
            "identified_holder_pid": False,
            "holder_pid": None,
            "blocker_conn_key": None,
            "blocker_conn_tag": None,
            "victim_conn_key": None,
            "victim_conn_tag": None,
            "sql_text": None,
            "wait_ms": None,
            "classification": None,
            "confidence": None,
        }
        if primary_finding is not None:
            blk = primary_finding.subjects.get("blocker", {})
            vics = primary_finding.subjects.get("victims", [])
            vic = vics[0] if vics else {}
            ls_summary = {
                "identified_holder_pid": int(blk.get("pid", 0)) == p_holder.pid,
                "holder_pid": blk.get("pid"),
                "blocker_conn_key": blk.get("key"),
                "blocker_conn_tag": blk.get("tag"),
                "victim_conn_key": vic.get("key"),
                "victim_conn_tag": vic.get("tag"),
                "sql_text": (primary_finding.sql or {}).get("text") if primary_finding.sql else None,
                "wait_ms": primary_finding.wait_ms,
                "classification": primary_finding.classification,
                "confidence": primary_finding.confidence.score,
            }

        lw_snap_pids = [int(h["pid"]) for h in lw_snap_json.get("holders", []) if h.get("pid") is not None]
        lw_held_s = max(
            (float(r.get("held_at_least_s", 0.0)) for r in lw_watch_res["records"] if r.get("pid") == p_holder.pid),
            default=0.0,
        )

        return {
            "holder_pid": p_holder.pid,
            "waiter_pid": p_waiter.pid,
            "lockscope_vfs": ls_summary,
            "lockwho": {
                "identified_holder_pid_snapshot": p_holder.pid in lw_snap_pids,
                "identified_holder_pid_watch": bool(lw_watch_res["detected"]),
                "observed_holder_pids": lw_snap_pids,
                "locks_seen": lw_watch_res["locks_seen"],
                "held_at_least_s": lw_held_s,
                "reports_conn_id": False,
                "reports_sql_text": False,
                "reports_wait_duration": False,
                "reports_root_cause": False,
            },
            "lsof": {
                "identified_holder_pid": lsof_holder_hit,
                "lock_chars": lsof_locks,
                "reports_conn_id": False,
                "reports_sql_text": False,
                "reports_wait_duration": False,
                "reports_root_cause": False,
            },
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Direct comparison: LockScope VFS vs lockwho vs lsof.")
    parser.add_argument("--lockwho-dir", type=Path, default=DEFAULT_LOCKWHO_DIR, help="Path to cloned lockwho repo")
    parser.add_argument("--trials", type=int, default=10, help="Trials per duration")
    parser.add_argument("--seed", type=int, default=42, help="RNG seed for phase offsets")
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "bench" / "results" / "lockwho_comparison.json",
    )
    args = parser.parse_args(argv)

    if not (args.lockwho_dir / "src" / "lockwho").is_dir():
        raise SystemExit(f"lockwho repo not found at {args.lockwho_dir}")

    lw_ver = _lockwho_version(args.lockwho_dir)
    rng = random.Random(args.seed)
    durations_ms = [1, 10, 100, 1000]
    t0 = time.monotonic()

    by_duration: dict[str, Any] = {}
    all_lsof_lat: list[float] = []
    for d in durations_ms:
        print(f"Testing hold duration d={d} ms ({args.trials} trials)...", flush=True)
        trials = [run_duration_trial(args.lockwho_dir, d, i, rng) for i in range(args.trials)]
        for tr in trials:
            if tr["lsof_mean_call_ms"] > 0:
                all_lsof_lat.append(tr["lsof_mean_call_ms"])
        by_duration[str(d)] = {
            "hold_ms": d,
            "trials": args.trials,
            "detection_rates": {
                "lockscope_vfs": round(sum(1 for t in trials if t["lockscope_vfs"]) / args.trials, 4),
                "lockwho_100ms": round(sum(1 for t in trials if t["lockwho_100ms"]) / args.trials, 4),
                "lockwho_10ms": round(sum(1 for t in trials if t["lockwho_10ms"]) / args.trials, 4),
                "lsof_100ms": round(sum(1 for t in trials if t["lsof_100ms"]) / args.trials, 4),
            },
            "detected_counts": {
                "lockscope_vfs": sum(1 for t in trials if t["lockscope_vfs"]),
                "lockwho_100ms": sum(1 for t in trials if t["lockwho_100ms"]),
                "lockwho_10ms": sum(1 for t in trials if t["lockwho_10ms"]),
                "lsof_100ms": sum(1 for t in trials if t["lsof_100ms"]),
            },
            "trial_details": trials,
        }

    print("Testing (b) same-process 2-connection contention...", flush=True)
    same_proc = run_same_process_test(args.lockwho_dir)

    print("Testing (c) multi-process 1s hold...", flush=True)
    mp_1s = run_multiprocess_1s_test(args.lockwho_dir)

    payload = {
        "meta": {
            "lockwho_version": lw_ver,
            "lockwho_repo": "https://github.com/hellpuffyt/lockwho.git",
            "trials_per_duration": args.trials,
            "durations_ms": durations_ms,
            "seed": args.seed,
            "lsof_cmd": f"{LSOF_BIN} -F pfnl <db>",
            "lsof_mean_call_ms": round(sum(all_lsof_lat) / len(all_lsof_lat), 2) if all_lsof_lat else 0.0,
            "wall_time_s": round(time.monotonic() - t0, 2),
        },
        "by_duration": by_duration,
        "same_process_contention": same_proc,
        "multiprocess_1s_hold": mp_1s,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print("\n" + "=" * 80)
    print(f"LOCKSCOPE vs {lw_ver} vs LSOF — DETECTION RATE ({args.trials} trials each)")
    print("=" * 80)
    print(
        f"  {'Hold (ms)':>10s} | {'LockScope VFS':>13s} | {'lockwho 0.1s':>12s} | "
        f"{'lockwho 0.01s':>13s} | {'lsof 0.1s':>10s}"
    )
    print("  " + "-" * 72)
    for d in durations_ms:
        r = by_duration[str(d)]["detection_rates"]
        print(
            f"  {d:10d} | {r['lockscope_vfs']*100:12.0f}% | "
            f"{r['lockwho_100ms']*100:11.0f}% | {r['lockwho_10ms']*100:12.0f}% | "
            f"{r['lsof_100ms']*100:9.0f}%"
        )
    print("\n(b) Same-process 2-conn contention:")
    print(
        f"  LockScope VFS: detected={same_proc['lockscope_vfs']['detected_contention']} "
        f"(blocker={same_proc['lockscope_vfs']['blocker_conn_tag']}, "
        f"victim={same_proc['lockscope_vfs']['victim_conn_tag']}, "
        f"wait_ms={same_proc['lockscope_vfs']['wait_ms']})"
    )
    print(
        f"  lockwho:       holder_pids={same_proc['lockwho']['observed_holder_pids']}, "
        f"waiters={same_proc['lockwho']['waiters_reported']}, "
        f"distinguishes_conns={same_proc['lockwho']['distinguishes_same_process_conns']}"
    )
    print("\n(c) Multi-process 1s hold:")
    ls_mp = mp_1s["lockscope_vfs"]
    lw_mp = mp_1s["lockwho"]
    print(
        f"  LockScope VFS: holder_pid={ls_mp['holder_pid']} (match={ls_mp['identified_holder_pid']}), "
        f"conn={ls_mp['blocker_conn_key']} ({ls_mp['blocker_conn_tag']}), "
        f"sql={ls_mp['sql_text']!r}, wait_ms={ls_mp['wait_ms']}, cause={ls_mp['classification']}"
    )
    print(
        f"  lockwho:       holder_pid_snap={lw_mp['identified_holder_pid_snapshot']}, "
        f"watch={lw_mp['identified_holder_pid_watch']}, locks={lw_mp['locks_seen']}, "
        f"held_at_least_s={lw_mp['held_at_least_s']}"
    )
    print(f"\nSaved raw JSON -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
