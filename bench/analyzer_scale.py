#!/usr/bin/env python3
"""Analyzer scaling benchmark (Day 5).

Generates synthetic SQLite lock traces of 10k, 100k, 500k (and 1M) events
using TraceBuilder (tests/fixtures/simgen.py), runs each scale in an isolated
subprocess for accurate peak RSS, times each pipeline phase:
  ingest -> merge -> replay+waits -> graph -> classify
and saves raw JSON to bench/results/analyzer_scaling.json.
"""

from __future__ import annotations

import argparse
import json
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
for p in (str(ROOT), str(ROOT / "analyzer")):
    if p not in sys.path:
        sys.path.insert(0, p)

from lockscope.classify import classify_findings
from lockscope.config import AnalyzerConfig
from lockscope.graph import build_blocking_graph
from lockscope.ingest import ingest_traces
from lockscope.merge import merge_traces
from lockscope.waits import replay_and_reconstruct_waits
from tests.fixtures.simgen import TraceBuilder, write_jsonl


def generate_scaled_trace(target_events: int, out_path: Path) -> int:
    """Generate a realistic 2-connection rollback trace with ~target_events records."""
    tb = TraceBuilder("boot-scale-1", 4001, 80000, base_ns=1_000_000_000_000)
    tb.emit("db_open", db_no=1, db_id="259:2:9901", path="/tmp/scale.db", dev=66306, ino=9901)
    for c in (1, 2):
        tb.emit("file_open", file_no=c, db_no=1, role="main_db", path="/tmp/scale.db", flags=6, rc=0)
        tb.emit("conn_open", conn_no=c, tid_open=4000 + c)
        tb.emit("conn_bind", conn_no=c, file_no=c, db_no=1, via="file_pointer")
        tb.emit("conn_tag", conn_no=c, tag=f"worker-{c}")
    tb.emit("sql_def", sql_id="aaaa1111bbbb2222", len=25, truncated=False, text="INSERT INTO t VALUES (?)")

    stmt_no = 1
    cycle = 0
    # Leave room for proc_end (1 event)
    while len(tb.records) + 12 < target_events:
        cycle += 1
        if cycle % 50 == 0 and len(tb.records) + 16 < target_events:
            # Contended cycle: conn 1 holds RESERVED, conn 2 gets BUSY x2 then succeeds
            s1 = stmt_no
            stmt_no += 1
            s2 = stmt_no
            stmt_no += 1
            tb.emit("stmt_start", conn_no=1, stmt_no=s1, sql_id="aaaa1111bbbb2222", autocommit=False, txn="NONE", active_after=1, tid=4001)
            tb.emit("lock", call_dur_ns=400, file_no=1, db_no=1, conn_no=1, lvl_req="SHARED", lvl_before="NONE", rc=0, ok=True, ctx="S", stmt_no=s1, active=1, txn="WRITE", tid=4001)
            tb.emit("lock", call_dur_ns=400, file_no=1, db_no=1, conn_no=1, lvl_req="RESERVED", lvl_before="SHARED", rc=0, ok=True, ctx="S", stmt_no=s1, active=1, txn="WRITE", tid=4001)
            tb.advance(20_000_000)
            tb.emit("stmt_start", conn_no=2, stmt_no=s2, sql_id="aaaa1111bbbb2222", autocommit=False, txn="NONE", active_after=1, tid=4002)
            tb.emit("lock", call_dur_ns=300, file_no=2, db_no=1, conn_no=2, lvl_req="SHARED", lvl_before="NONE", rc=0, ok=True, ctx="S", stmt_no=s2, active=1, txn="READ", tid=4002)
            tb.emit("lock", call_dur_ns=300, file_no=2, db_no=1, conn_no=2, lvl_req="RESERVED", lvl_before="SHARED", rc=5, ok=False, ctx="S", stmt_no=s2, active=1, txn="READ", tid=4002)
            tb.emit("sleep", conn_no=2, file_no=2, us=60_000, tid=4002)
            tb.advance(60_000_000)
            tb.emit("lock", call_dur_ns=300, file_no=2, db_no=1, conn_no=2, lvl_req="RESERVED", lvl_before="SHARED", rc=5, ok=False, ctx="S", stmt_no=s2, active=1, txn="READ", tid=4002)
            tb.advance(20_000_000)
            tb.emit("unlock", call_dur_ns=300, file_no=1, db_no=1, conn_no=1, lvl_to="NONE", lvl_before="RESERVED", rc=0, ctx="S", stmt_no=s1, active=1, txn="NONE", tid=4001)
            tb.emit("stmt_end", conn_no=1, stmt_no=s1, dur_ns=100_000_000, txn="NONE", active_after=0, tid=4001)
            tb.advance(1_000_000)
            tb.emit("lock", call_dur_ns=300, file_no=2, db_no=1, conn_no=2, lvl_req="RESERVED", lvl_before="SHARED", rc=0, ok=True, ctx="S", stmt_no=s2, active=1, txn="WRITE", tid=4002)
            tb.emit("unlock", call_dur_ns=300, file_no=2, db_no=1, conn_no=2, lvl_to="NONE", lvl_before="RESERVED", rc=0, ctx="S", stmt_no=s2, active=1, txn="NONE", tid=4002)
            tb.emit("stmt_end", conn_no=2, stmt_no=s2, dur_ns=82_000_000, txn="NONE", active_after=0, tid=4002)
        else:
            # Fast uncontended write transaction (5 events)
            s = stmt_no
            stmt_no += 1
            c = 1 if (cycle & 1) else 2
            tid = 4000 + c
            tb.emit("stmt_start", conn_no=c, stmt_no=s, sql_id="aaaa1111bbbb2222", autocommit=True, txn="NONE", active_after=1, tid=tid)
            tb.emit("lock", call_dur_ns=300, file_no=c, db_no=1, conn_no=c, lvl_req="SHARED", lvl_before="NONE", rc=0, ok=True, ctx="S", stmt_no=s, active=1, txn="WRITE", tid=tid)
            tb.emit("lock", call_dur_ns=300, file_no=c, db_no=1, conn_no=c, lvl_req="RESERVED", lvl_before="SHARED", rc=0, ok=True, ctx="S", stmt_no=s, active=1, txn="WRITE", tid=tid)
            tb.emit("unlock", call_dur_ns=300, file_no=c, db_no=1, conn_no=c, lvl_to="NONE", lvl_before="RESERVED", rc=0, ctx="S", stmt_no=s, active=1, txn="NONE", tid=tid)
            tb.emit("stmt_end", conn_no=c, stmt_no=s, dur_ns=5_000, txn="NONE", active_after=0, tid=tid)
            tb.advance(50_000)

    records = tb.finish()
    write_jsonl(out_path, records)
    return len(records)


def run_single_scale(target_events: int) -> dict[str, Any]:
    """Generate trace, time each analyzer phase, and capture peak RSS in this process."""
    with tempfile.TemporaryDirectory(prefix=f"ls_scale_{target_events}_") as tmp:
        trace_path = Path(tmp) / f"proc-scale-{target_events}.jsonl"
        t_gen0 = time.perf_counter()
        actual_events = generate_scaled_trace(target_events, trace_path)
        gen_s = time.perf_counter() - t_gen0
        file_mb = trace_path.stat().st_size / (1024 * 1024)

        cfg = AnalyzerConfig()

        t0 = time.perf_counter()
        bundle = ingest_traces(trace_path)
        t1 = time.perf_counter()
        merged = merge_traces(bundle, cfg)
        t2 = time.perf_counter()
        replay = replay_and_reconstruct_waits(merged, cfg)
        t3 = time.perf_counter()
        graph = build_blocking_graph(merged, replay, cfg)
        t4 = time.perf_counter()
        findings, _ = classify_findings(merged, replay, graph, cfg, use_os=False)
        t5 = time.perf_counter()

        ru = resource.getrusage(resource.RUSAGE_SELF)
        peak_rss_mb = ru.ru_maxrss / 1024.0  # Linux ru_maxrss is in KiB

        total_s = t5 - t0
        return {
            "target_events": target_events,
            "actual_events": actual_events,
            "trace_size_mb": round(file_mb, 2),
            "gen_s": round(gen_s, 3),
            "phases_s": {
                "ingest": round(t1 - t0, 4),
                "merge": round(t2 - t1, 4),
                "replay_waits": round(t3 - t2, 4),
                "graph": round(t4 - t3, 4),
                "classify": round(t5 - t4, 4),
            },
            "total_s": round(total_s, 4),
            "events_per_sec": round(actual_events / total_s, 1) if total_s > 0 else 0.0,
            "peak_rss_mb": round(peak_rss_mb, 2),
            "waits_reconstructed": len(replay.waits),
            "findings": len(findings),
            "model_divergence": int(replay.model_divergence),
            "dropped_events": int(bundle.integrity.dropped),
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LockScope analyzer scaling benchmark.")
    parser.add_argument("--single", type=int, default=None, help="Run a single scale in-process and print JSON")
    parser.add_argument(
        "--scales",
        default="10000,100000,500000,1000000",
        help="Comma-separated event counts",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "bench" / "results" / "analyzer_scaling.json",
    )
    args = parser.parse_args(argv)

    if args.single is not None:
        res = run_single_scale(args.single)
        print(json.dumps(res))
        return 0

    scales = [int(s.strip()) for s in args.scales.split(",") if s.strip()]
    results: list[dict[str, Any]] = []
    t_all = time.monotonic()

    for n in scales:
        print(f"Benchmarking {n:,} events...", flush=True)
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--single", str(n)],
            capture_output=True,
            text=True,
            timeout=300,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Scale {n} failed (rc={proc.returncode}):\n{proc.stderr}")
        row = json.loads(proc.stdout.strip().splitlines()[-1])
        results.append(row)
        print(
            f"  {row['actual_events']:9,d} ev | total={row['total_s']:6.2f}s | "
            f"{row['events_per_sec']:9,.0f} ev/s | peak_rss={row['peak_rss_mb']:6.1f} MB | "
            f"div={row['model_divergence']}",
            flush=True,
        )

    payload = {
        "meta": {
            "scales": scales,
            "wall_time_s": round(time.monotonic() - t_all, 2),
        },
        "results": results,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print("\n" + "=" * 96)
    print("ANALYZER SCALING SUMMARY")
    print("=" * 96)
    print(
        f"  {'Events':>10s} | {'Ingest':>7s} | {'Merge':>7s} | {'Replay':>7s} | "
        f"{'Graph':>7s} | {'Class':>7s} | {'Total':>7s} | {'Ev/sec':>10s} | {'Peak RSS':>9s}"
    )
    print("  " + "-" * 90)
    for r in results:
        ph = r["phases_s"]
        print(
            f"  {r['actual_events']:10,d} | {ph['ingest']:6.3f}s | {ph['merge']:6.3f}s | "
            f"{ph['replay_waits']:6.3f}s | {ph['graph']:6.3f}s | {ph['classify']:6.3f}s | "
            f"{r['total_s']:6.3f}s | {r['events_per_sec']:10,.0f} | {r['peak_rss_mb']:7.1f} MB"
        )
    print(f"\nSaved raw JSON -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
