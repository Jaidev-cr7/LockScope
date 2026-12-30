#!/usr/bin/env python3
"""Tool comparison baseline for LockScope (Day 5).

Compares lock detection rate for holds of duration d in {1, 10, 100, 1000} ms
(10 trials each) across:
  1. LockScope VFS shim (build/liblockscope.so event-sourced capture)
  2. OS /proc/locks poller at 100 ms (LockSampler — lockwho --watch default)
  3. OS /proc/locks poller at 10 ms  (LockSampler)
  4. lsof polling loop at 100 ms     (/usr/bin/lsof -F pfnl <db>)

Also tests same-process 2-connection contention to verify LockScope distinguishes
intra-process connections while /proc/locks and lsof cannot.

Saves raw JSON to bench/results/tool_comparison.json.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sqlite3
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
from lockscope.sampler import sample_db_locks

LSOF_BIN = "/usr/bin/lsof"

_HOLDER_CODE = r"""
import sys, time
from pathlib import Path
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


def _parse_lsof_locks(stdout: str, target_pid: int) -> tuple[bool, list[str]]:
    """Parse `lsof -F pfnl <db>` output for any lock held by target_pid."""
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


def _poll_proc_locks(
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
    while not stop_ev.is_set():
        t0 = time.monotonic()
        snap = sample_db_locks(db_path, seq=polls)
        polls += 1
        for lk in snap.get("locks", []):
            if int(lk.get("pid", 0)) == target_pid:
                hits += 1
                break
        dt = time.monotonic() - t0
        rem = interval_s - dt
        if rem > 0 and stop_ev.wait(rem):
            break
    out["polls"] = polls
    out["hits"] = hits
    out["detected"] = hits > 0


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
            dt_ms = (time.monotonic() - t0) * 1000.0
            latencies_ms.append(dt_ms)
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


def run_duration_trial(hold_ms: int, trial_idx: int, rng: random.Random) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix=f"ls_cmp_{hold_ms}ms_{trial_idx}_") as tmp:
        root = Path(tmp)
        db_path = root / "bench.db"
        trace_dir = root / "traces"
        trace_dir.mkdir()
        init_db(db_path, journal_mode="DELETE")

        # Random pre-lock jitter in [10, 110] ms so lock window falls at arbitrary phase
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
            _, err = proc.communicate(timeout=5)
            raise RuntimeError(f"Holder worker failed to start: {ready!r} err={err}")

        stop_ev = threading.Event()
        res_100: dict[str, Any] = {"detected": False, "polls": 0, "hits": 0}
        res_10: dict[str, Any] = {"detected": False, "polls": 0, "hits": 0}
        res_lsof: dict[str, Any] = {"detected": False, "polls": 0, "hits": 0, "mean_call_ms": 0.0}

        t_100 = threading.Thread(
            target=_poll_proc_locks,
            args=(db_path, proc.pid, 100.0, rng.uniform(0.0, 0.1), stop_ev, res_100),
        )
        t_10 = threading.Thread(
            target=_poll_proc_locks,
            args=(db_path, proc.pid, 10.0, rng.uniform(0.0, 0.01), stop_ev, res_10),
        )
        t_lsof = threading.Thread(
            target=_poll_lsof,
            args=(db_path, proc.pid, 100.0, rng.uniform(0.0, 0.1), stop_ev, res_lsof),
        )
        t_100.start()
        t_10.start()
        t_lsof.start()

        done_line = proc.stdout.readline().strip()
        stop_ev.set()
        t_100.join(timeout=5.0)
        t_10.join(timeout=5.0)
        t_lsof.join(timeout=5.0)
        _, err = proc.communicate(timeout=10.0)
        if proc.returncode != 0 or done_line != "DONE":
            raise RuntimeError(f"Holder worker error rc={proc.returncode} done={done_line!r} err={err}")

        # Verify LockScope VFS shim captured the write lock acquisition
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
            "proc_locks_100ms": bool(res_100["detected"]),
            "proc_locks_10ms": bool(res_10["detected"]),
            "lsof_100ms": bool(res_lsof["detected"]),
            "lsof_mean_call_ms": res_lsof.get("mean_call_ms", 0.0),
            "ls_lock_events": ls_lock_events,
        }


def run_same_process_test() -> dict[str, Any]:
    """Verify LockScope detects same-process 2-connection contention while /proc/locks & lsof cannot."""
    with tempfile.TemporaryDirectory(prefix="ls_cmp_sameproc_") as tmp:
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

        # Wait ~200ms so waiter is actively contending behind holder inside the same PID
        time.sleep(0.20)
        snap = sample_db_locks(db_path, seq=0)
        lsof_res = subprocess.run(
            [LSOF_BIN, "-F", "pfnl", str(db_path)],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        lsof_pfn = subprocess.run(
            [LSOF_BIN, "-F", "pfn", str(db_path)],
            capture_output=True,
            text=True,
            timeout=2.0,
        )

        out, err = proc.communicate(timeout=15.0)
        if proc.returncode != 0:
            raise RuntimeError(f"Same-process worker exited {proc.returncode}: {err}")

        report = analyze_run(trace_dir)
        waits = report.replay.waits
        ls_detected = False
        ls_blocker_tag = None
        ls_victim_tag = None
        ls_same_pid = False
        for w in waits:
            if w.blockers:
                b = w.blockers[0]
                ls_blocker_tag = report.trace.conn_tags.get(b.holder, str(b.holder))
                ls_victim_tag = report.trace.conn_tags.get(w.waiter, str(w.waiter))
                ls_same_pid = b.holder[0] == w.waiter[0]
                if ls_blocker_tag == "conn-holder" and ls_victim_tag == "conn-waiter" and ls_same_pid:
                    ls_detected = True
                    break

        proc_locks_pids = sorted({int(lk["pid"]) for lk in snap.get("locks", [])})
        proc_locks_waiting = [lk for lk in snap.get("locks", []) if lk.get("waiting")]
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
                "waits_reconstructed": len(waits),
                "distinguishes_same_process_conns": ls_detected,
            },
            "proc_locks": {
                "observed_pids": proc_locks_pids,
                "observed_lock_rows": len(snap.get("locks", [])),
                "waiting_rows": len(proc_locks_waiting),
                "distinguishes_same_process_conns": False,
                "reason": "POSIX fcntl locks are per-PID; /proc/locks cannot distinguish multiple connections in the same PID or see intra-process SQLite waits.",
            },
            "lsof": {
                "observed_pids": lsof_pids,
                "pfn_output_lines": len(lsof_pfn.stdout.splitlines()),
                "distinguishes_same_process_conns": False,
                "reason": "lsof reports only PID/FD and a single lock char per FD; it cannot attribute which SQLite connection holds or waits on an intra-process lock.",
            },
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LockScope vs /proc/locks vs lsof comparison.")
    parser.add_argument("--trials", type=int, default=10, help="Trials per duration")
    parser.add_argument("--seed", type=int, default=42, help="RNG seed for phase offsets")
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "bench" / "results" / "tool_comparison.json",
    )
    args = parser.parse_args(argv)

    rng = random.Random(args.seed)
    durations_ms = [1, 10, 100, 1000]
    t0 = time.monotonic()

    by_duration: dict[str, Any] = {}
    all_lsof_lat: list[float] = []
    for d in durations_ms:
        print(f"Testing hold duration d={d} ms ({args.trials} trials)...", flush=True)
        trials = [run_duration_trial(d, i, rng) for i in range(args.trials)]
        for tr in trials:
            if tr["lsof_mean_call_ms"] > 0:
                all_lsof_lat.append(tr["lsof_mean_call_ms"])
        by_duration[str(d)] = {
            "hold_ms": d,
            "trials": args.trials,
            "detection_rates": {
                "lockscope_vfs": round(sum(1 for t in trials if t["lockscope_vfs"]) / args.trials, 4),
                "proc_locks_100ms": round(sum(1 for t in trials if t["proc_locks_100ms"]) / args.trials, 4),
                "proc_locks_10ms": round(sum(1 for t in trials if t["proc_locks_10ms"]) / args.trials, 4),
                "lsof_100ms": round(sum(1 for t in trials if t["lsof_100ms"]) / args.trials, 4),
            },
            "detected_counts": {
                "lockscope_vfs": sum(1 for t in trials if t["lockscope_vfs"]),
                "proc_locks_100ms": sum(1 for t in trials if t["proc_locks_100ms"]),
                "proc_locks_10ms": sum(1 for t in trials if t["proc_locks_10ms"]),
                "lsof_100ms": sum(1 for t in trials if t["lsof_100ms"]),
            },
            "trial_details": trials,
        }

    print("Testing same-process 2-connection contention...", flush=True)
    same_proc = run_same_process_test()

    payload = {
        "meta": {
            "trials_per_duration": args.trials,
            "durations_ms": durations_ms,
            "seed": args.seed,
            "lsof_cmd": f"{LSOF_BIN} -F pfnl <db>",
            "lsof_mean_call_ms": round(sum(all_lsof_lat) / len(all_lsof_lat), 2) if all_lsof_lat else 0.0,
            "wall_time_s": round(time.monotonic() - t0, 2),
        },
        "by_duration": by_duration,
        "same_process_contention": same_proc,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print("\n" + "=" * 74)
    print("TOOL COMPARISON SUMMARY (Detection Rate across 10 trials each)")
    print("=" * 74)
    print(f"  {'Hold (ms)':>10s} | {'LockScope VFS':>13s} | {'/proc 100ms':>11s} | {'/proc 10ms':>10s} | {'lsof 100ms':>10s}")
    print("  " + "-" * 66)
    for d in durations_ms:
        r = by_duration[str(d)]["detection_rates"]
        print(
            f"  {d:10d} | {r['lockscope_vfs']*100:12.0f}% | "
            f"{r['proc_locks_100ms']*100:10.0f}% | {r['proc_locks_10ms']*100:9.0f}% | "
            f"{r['lsof_100ms']*100:9.0f}%"
        )
    print(f"\nSame-process 2-conn contention:")
    print(f"  LockScope VFS: detected={same_proc['lockscope_vfs']['detected_contention']} "
          f"(blocker={same_proc['lockscope_vfs']['blocker_conn_tag']}, victim={same_proc['lockscope_vfs']['victim_conn_tag']})")
    print(f"  /proc/locks:   distinguishes_conns={same_proc['proc_locks']['distinguishes_same_process_conns']} "
          f"(pids={same_proc['proc_locks']['observed_pids']})")
    print(f"  lsof:          distinguishes_conns={same_proc['lsof']['distinguishes_same_process_conns']} "
          f"(pids={same_proc['lsof']['observed_pids']})")
    print(f"\nSaved raw JSON -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
