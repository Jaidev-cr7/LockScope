#!/usr/bin/env python3
"""Reproducible post-audit targeted micro-write benchmark (W2, W5 x B0/B3/B5).

Pins execution to P-core threads (default CPUs 0-11), runs ABBA-ordered
repetitions of `bench.run_smoke.run_cell`, and writes machine-readable raw rows,
medians, drop percentages, and host environment metadata to JSON.

Usage:
    PYTHONPATH=analyzer:. python3 bench/run_microwrite_targeted.py
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
for p in (str(ROOT), str(ROOT / "analyzer")):
    if p not in sys.path:
        sys.path.insert(0, p)

from bench.run_smoke import capture_env, run_cell

WORKLOADS = ("W2_single_writer_auto", "W5_high_contention_8w")
CONFIGS_FWD = ("B0", "B3", "B5")
CONFIGS_REV = ("B5", "B3", "B0")


def _parse_cpu_list(spec: str) -> set[int]:
    cpus: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            cpus.update(range(int(lo), int(hi) + 1))
        else:
            cpus.add(int(part))
    return cpus


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LockScope targeted micro-write benchmark.")
    parser.add_argument("--reps", type=int, default=3, help="Repetitions per workload/config (default 3)")
    parser.add_argument("--duration", type=float, default=2.0, help="Seconds per cell (default 2.0)")
    parser.add_argument("--cpus", default="0-11", help="CPU affinity mask (default 0-11 P-cores)")
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "bench" / "results" / "microwrite_targeted_post_audit.json",
        help="Output JSON path",
    )
    args = parser.parse_args(argv)

    pinned_cpus = sorted(_parse_cpu_list(args.cpus))
    if hasattr(os, "sched_setaffinity") and pinned_cpus:
        os.sched_setaffinity(0, set(pinned_cpus))

    env_meta = capture_env()
    env_meta["pinned_cpus"] = pinned_cpus

    raw_rows: list[dict[str, Any]] = []
    for rep in range(1, args.reps + 1):
        order = CONFIGS_FWD if (rep % 2 == 1) else CONFIGS_REV
        for workload in WORKLOADS:
            for cfg in order:
                with tempfile.TemporaryDirectory(prefix="ls_mw_") as tmp:
                    row = run_cell(workload, cfg, args.duration, Path(tmp))
                row["rep"] = rep
                raw_rows.append(row)

    by_wc: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in raw_rows:
        by_wc[(r["workload"], r["config"])].append(r)

    summary: list[dict[str, Any]] = []
    for workload in WORKLOADS:
        b0_med = statistics.median(r["ops_per_s"] for r in by_wc[(workload, "B0")])
        for cfg in CONFIGS_FWD:
            rs = by_wc[(workload, cfg)]
            med_ops = statistics.median(r["ops_per_s"] for r in rs)
            med_p95 = statistics.median(r["p95_us"] for r in rs)
            med_p99 = statistics.median(r["p99_us"] for r in rs)
            tot_ev = sum(int(r.get("trace_events", 0)) for r in rs)
            tot_dr = sum(int(r.get("events_dropped", 0)) for r in rs)
            tot_wall = sum(float(r.get("wall_s", 0.0)) for r in rs)
            tot_bytes = sum(int(r.get("trace_bytes", 0)) for r in rs)
            tot_ops = sum(int(r.get("ops", 0)) for r in rs)
            loss_pct = (100.0 * tot_dr / (tot_ev + tot_dr)) if (tot_ev + tot_dr) else 0.0
            ev_per_s = (tot_ev / tot_wall) if tot_wall > 0 else 0.0
            ovh_pct = (1.0 - med_ops / b0_med) * 100.0 if b0_med > 0 else 0.0
            entry = {
                "workload": workload,
                "config": cfg,
                "reps": len(rs),
                "duration_s": args.duration,
                "median_ops_per_s": round(med_ops, 2),
                "overhead_pct": round(ovh_pct, 2),
                "median_p95_us": round(med_p95, 2),
                "median_p99_us": round(med_p99, 2),
                "total_events": tot_ev,
                "total_drops": tot_dr,
                "loss_pct": round(loss_pct, 4),
                "sustained_events_per_s": round(ev_per_s, 1),
                "bytes_per_op": round(tot_bytes / tot_ops, 1) if tot_ops and tot_bytes else 0.0,
            }
            summary.append(entry)
            print(
                f"{workload:24s} {cfg:3s} med_ops/s={med_ops:9.1f} ovh={ovh_pct:+6.2f}% "
                f"p95={med_p95:6.1f}us p99={med_p99:6.1f}us ev={tot_ev:8d} drops={tot_dr:6d} "
                f"loss={loss_pct:5.2f}% ev/s={ev_per_s:8.1f}"
            )

    payload = {
        "meta": {
            "kind": "post_audit_targeted_microwrite",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "script": "bench/run_microwrite_targeted.py",
            "reps": args.reps,
            "duration_s": args.duration,
            "ordering": "ABBA",
            "cpus": args.cpus,
            "workloads": list(WORKLOADS),
            "configs": list(CONFIGS_FWD),
        },
        "env": env_meta,
        "summary": summary,
        "raw": raw_rows,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
