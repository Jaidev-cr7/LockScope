#!/usr/bin/env python3
"""Mixed-workload crash-recovery soak test (Day 5 T5-02).

Runs a 120-second (2-minute) continuous mixed-workload soak:
  - 2 persistent reader workers
  - 2 persistent writer workers
  - 1 killable worker periodically SIGKILLed every ~15s and respawned
  - LOCKSCOPE_RING_FILE=1 enabled on all workers for crash recovery
  - Samples RSS and open FD counts of all live workers every 10s

After the soak window:
  1. Verifies zero crashes in all surviving workers (clean exit rc=0).
  2. Runs `recover_run_dir` on the trace directory and verifies every SIGKILLed
     worker's `.ring` file recovers cleanly without errors.
  3. Runs `ingest_traces` + `merge_traces` and verifies clean trace ingestion.
  4. Verifies FD counts remain stable and RSS remains bounded.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
for p in (str(ROOT), str(ROOT / "analyzer")):
    if p not in sys.path:
        sys.path.insert(0, p)

from harness.scenarios._helpers import init_db, spawn_inline_worker
from lockscope.ingest import ingest_traces
from lockscope.merge import merge_traces
from lockscope.recover import recover_run_dir

_WORKER_CODE = r"""
import os, random, signal, sqlite3, sys, time
from pathlib import Path
from harness.scenarios._helpers import open_instrumented, flush_recorder

role = sys.argv[1]
tag = sys.argv[2]
db_path = sys.argv[3]
stop_file = Path(sys.argv[4])

stop_flag = False
def _on_term(_sig, _frm):
    global stop_flag
    stop_flag = True

signal.signal(signal.SIGTERM, _on_term)

conn = open_instrumented(db_path, tag, busy_timeout_ms=5000)
rng = random.Random(os.getpid())
ops = 0
busy_retries = 0

while not stop_flag and not stop_file.exists():
    try:
        if role == "reader":
            conn.execute("BEGIN DEFERRED")
            conn.execute("SELECT COUNT(*), MAX(val) FROM items").fetchone()
            time.sleep(rng.uniform(0.01, 0.04))
            conn.execute("COMMIT")
            ops += 1
        else:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO items(worker, val, pad) VALUES (?, ?, ?)",
                (tag, ops, "soak-" + ("x" * 32)),
            )
            time.sleep(rng.uniform(0.005, 0.025))
            conn.execute("COMMIT")
            ops += 1
            if ops % 40 == 0:
                conn.execute("DELETE FROM items WHERE id IN (SELECT id FROM items ORDER BY id LIMIT 20)")
    except sqlite3.OperationalError as exc:
        msg = str(exc).lower()
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        if "locked" in msg or "busy" in msg:
            busy_retries += 1
            time.sleep(0.01)
        else:
            raise
    time.sleep(rng.uniform(0.005, 0.02))

conn.close()
flush_recorder()
print(f"OK tag={tag} ops={ops} busy={busy_retries}", flush=True)
"""


def _read_proc_rss_mb(pid: int) -> float | None:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                kb = int(line.split()[1])
                return round(kb / 1024.0, 2)
    except (OSError, ValueError):
        return None
    return None


def _read_proc_fds(pid: int) -> int | None:
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return None


def _spawn_soak_worker(
    role: str,
    tag: str,
    db_path: Path,
    stop_file: Path,
    trace_dir: Path,
):
    return spawn_inline_worker(
        _WORKER_CODE,
        [role, tag, str(db_path), str(stop_file)],
        trace_dir,
        instrumented=True,
        extra_env={
            "LOCKSCOPE_RING_FILE": "1",
            "LOCKSCOPE_FLUSH_MS": "5",
        },
    )


def run_soak(duration_s: float = 120.0, kill_interval_s: float = 15.0, sample_interval_s: float = 10.0) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="ls_soak_") as tmp:
        root = Path(tmp)
        db_path = root / "soak.db"
        trace_dir = root / "traces"
        trace_dir.mkdir()
        stop_file = root / "STOP"
        init_db(db_path, journal_mode="WAL")

        survivors: list[tuple[str, Any]] = [
            ("reader-1", _spawn_soak_worker("reader", "reader-1", db_path, stop_file, trace_dir)),
            ("reader-2", _spawn_soak_worker("reader", "reader-2", db_path, stop_file, trace_dir)),
            ("writer-1", _spawn_soak_worker("writer", "writer-1", db_path, stop_file, trace_dir)),
            ("writer-2", _spawn_soak_worker("writer", "writer-2", db_path, stop_file, trace_dir)),
        ]

        kill_idx = 1
        killable_tag = f"killable-{kill_idx}"
        killable_proc = _spawn_soak_worker("writer", killable_tag, db_path, stop_file, trace_dir)

        killed_pids: list[dict[str, Any]] = []
        samples: list[dict[str, Any]] = []
        early_crashes: list[dict[str, Any]] = []

        t0 = time.monotonic()
        next_kill = t0 + kill_interval_s
        next_sample = t0 + 2.0  # take initial baseline sample early

        print(f"Starting {duration_s:.0f}s mixed-workload crash-recovery soak (kill every {kill_interval_s:.0f}s, sample every {sample_interval_s:.0f}s)...", flush=True)

        while True:
            now = time.monotonic()
            elapsed = now - t0
            if elapsed >= duration_s:
                break

            # Check surviving workers for unexpected early exits
            for tag, p in survivors:
                rc = p.poll()
                if rc is not None:
                    out, err = p.communicate(timeout=5)
                    early_crashes.append({"tag": tag, "pid": p.pid, "rc": rc, "stderr": err[-400:]})

            if early_crashes:
                print(f"[FAIL] Surviving worker crashed early: {early_crashes}", flush=True)
                break

            # Sample RSS and open FDs
            if now >= next_sample:
                proc_metrics: dict[str, dict[str, Any]] = {}
                for tag, p in survivors:
                    proc_metrics[tag] = {
                        "pid": p.pid,
                        "rss_mb": _read_proc_rss_mb(p.pid),
                        "fds": _read_proc_fds(p.pid),
                    }
                if killable_proc.poll() is None:
                    proc_metrics[killable_tag] = {
                        "pid": killable_proc.pid,
                        "rss_mb": _read_proc_rss_mb(killable_proc.pid),
                        "fds": _read_proc_fds(killable_proc.pid),
                    }
                samples.append({"t_s": round(elapsed, 1), "procs": proc_metrics})
                max_rss = max((m["rss_mb"] or 0.0) for m in proc_metrics.values())
                max_fds = max((m["fds"] or 0) for m in proc_metrics.values())
                print(
                    f"  [t={elapsed:5.1f}s] alive={len(proc_metrics)} max_rss={max_rss:5.1f} MB "
                    f"max_fds={max_fds:3d} kills={len(killed_pids)}",
                    flush=True,
                )
                next_sample = now + sample_interval_s

            # Periodic SIGKILL of killable worker
            if now >= next_kill and (duration_s - elapsed) > 3.0:
                kpid = killable_proc.pid
                try:
                    os.kill(kpid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                killable_proc.wait(timeout=5)
                killed_pids.append({"tag": killable_tag, "pid": kpid, "t_s": round(elapsed, 1)})
                print(f"  [t={elapsed:5.1f}s] SIGKILL {killable_tag} (pid={kpid})", flush=True)

                kill_idx += 1
                role = "writer" if (kill_idx % 2 == 1) else "reader"
                killable_tag = f"killable-{kill_idx}"
                killable_proc = _spawn_soak_worker(role, killable_tag, db_path, stop_file, trace_dir)
                next_kill = now + kill_interval_s

            time.sleep(0.25)

        # Clean shutdown of all live workers
        stop_file.write_text("stop\n", encoding="utf-8")
        all_live = list(survivors) + [(killable_tag, killable_proc)]
        survivor_results: list[dict[str, Any]] = []
        for tag, p in all_live:
            if p.poll() is None:
                try:
                    out, err = p.communicate(timeout=15)
                except Exception:
                    p.terminate()
                    out, err = p.communicate(timeout=5)
            else:
                out, err = p.communicate(timeout=5)
            survivor_results.append({
                "tag": tag,
                "pid": p.pid,
                "rc": p.returncode,
                "stdout": out.strip(),
                "stderr": err.strip()[-400:],
            })

        surviving_crashes = [r for r in survivor_results if r["rc"] != 0]

        # Crash recovery of .ring files
        ring_files = sorted(trace_dir.glob("proc-*.ring"))
        recovered = recover_run_dir(trace_dir)
        recovered_summary = [{"path": str(p.name), "records": n} for p, n in recovered]

        # Ingest + merge verification
        ingest_error: str | None = None
        processes_ingested = 0
        merged_events = 0
        dropped_events = 0
        killed_in_trace = 0
        try:
            bundle = ingest_traces(trace_dir)
            merged = merge_traces(bundle)
            processes_ingested = len(bundle.processes)
            merged_events = len(merged.events)
            dropped_events = int(bundle.integrity.dropped)
            ingested_pids = {pinfo.pid: pinfo.ended for pinfo in bundle.processes.values()}
            killed_in_trace = sum(1 for k in killed_pids if k["pid"] in ingested_pids)
        except Exception as exc:
            ingest_error = f"{type(exc).__name__}: {exc}"

        # Analyze RSS and FD stability across surviving workers
        surv_tags = [t for t, _ in survivors]
        rss_by_tag: dict[str, list[float]] = {t: [] for t in surv_tags}
        fds_by_tag: dict[str, list[int]] = {t: [] for t in surv_tags}
        for s in samples:
            for t in surv_tags:
                m = s["procs"].get(t, {})
                if m.get("rss_mb") is not None:
                    rss_by_tag[t].append(m["rss_mb"])
                if m.get("fds") is not None:
                    fds_by_tag[t].append(m["fds"])

        max_rss_overall = max((max(v) for v in rss_by_tag.values() if v), default=0.0)
        rss_growth_max = max(
            ((v[-1] - v[0]) for v in rss_by_tag.values() if len(v) >= 2),
            default=0.0,
        )
        max_fds_overall = max((max(v) for v in fds_by_tag.values() if v), default=0)
        fd_growth_max = max(
            ((v[-1] - v[0]) for v in fds_by_tag.values() if len(v) >= 2),
            default=0,
        )

        # Verdicts
        checks = {
            "zero_surviving_crashes": len(early_crashes) == 0 and len(surviving_crashes) == 0,
            "sigkills_executed": len(killed_pids) >= 1,
            "ring_files_present_for_killed": len(ring_files) >= len(killed_pids),
            "all_rings_recovered_cleanly": len(recovered) == len(ring_files) and len(ring_files) > 0,
            "killed_workers_in_trace": ingest_error is None and killed_in_trace == len(killed_pids),
            "ingest_and_merge_ok": ingest_error is None and merged_events > 100 and processes_ingested >= len(survivors) + len(killed_pids),
            "fds_stable": fd_growth_max <= 4 and max_fds_overall <= 64,
            "rss_bounded": max_rss_overall < 256.0 and rss_growth_max < 50.0,
        }
        passed = all(checks.values())

        return {
            "passed": passed,
            "duration_s": round(time.monotonic() - t0, 2),
            "checks": checks,
            "ingest_error": ingest_error,
            "kills_performed": len(killed_pids),
            "killed_workers": killed_pids,
            "ring_files_found": len(ring_files),
            "rings_recovered": recovered_summary,
            "total_recovered_records": sum(n for _, n in recovered),
            "processes_ingested": processes_ingested,
            "merged_events": merged_events,
            "dropped_events": dropped_events,
            "max_rss_mb": round(max_rss_overall, 2),
            "max_rss_growth_mb": round(rss_growth_max, 2),
            "max_fds": max_fds_overall,
            "max_fd_growth": fd_growth_max,
            "survivor_results": survivor_results,
            "samples": samples,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LockScope mixed-workload crash-recovery soak test.")
    parser.add_argument("--duration", type=float, default=120.0, help="Soak duration in seconds (default: 120)")
    parser.add_argument("--kill-interval", type=float, default=15.0, help="SIGKILL interval in seconds (default: 15)")
    parser.add_argument("--sample-interval", type=float, default=10.0, help="RSS/FD sample interval in seconds (default: 10)")
    args = parser.parse_args(argv)

    res = run_soak(
        duration_s=args.duration,
        kill_interval_s=args.kill_interval,
        sample_interval_s=args.sample_interval,
    )

    print("\n" + "=" * 74)
    print("MIXED-WORKLOAD CRASH-RECOVERY SOAK SUMMARY")
    print("=" * 74)
    print(f"Duration:             {res['duration_s']}s")
    print(f"SIGKILLs performed:   {res['kills_performed']}")
    print(f"Ring files recovered: {len(res['rings_recovered'])}/{res['ring_files_found']} ({res['total_recovered_records']} unflushed records)")
    print(f"Processes ingested:   {res['processes_ingested']} | Merged events: {res['merged_events']:,} | Dropped: {res['dropped_events']}")
    print(f"Peak worker RSS:      {res['max_rss_mb']} MB (max growth: {res['max_rss_growth_mb']:+.2f} MB)")
    print(f"Peak worker open FDs: {res['max_fds']} (max growth: {res['max_fd_growth']:+d})")
    if res.get("ingest_error"):
        print(f"Ingest error:         {res['ingest_error']}")
    print("Checks:")
    for k, v in res["checks"].items():
        print(f"  [{'PASS' if v else 'FAIL'}] {k}")
    print(f"\nOVERALL VERDICT: {'PASS' if res['passed'] else 'FAIL'}")
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
