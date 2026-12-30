#!/usr/bin/env python3
"""Aggregate LockScope benchmark raw JSONL into medians, overhead %, and bootstrap 95% CIs."""

from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


def bootstrap_ci_median(vals: list[float], *, iters: int = 1000, seed: int = 42) -> tuple[float, float]:
    if not vals:
        return 0.0, 0.0
    if len(vals) == 1:
        return vals[0], vals[0]
    rng = random.Random(seed)
    n = len(vals)
    meds = sorted(statistics.median(rng.choices(vals, k=n)) for _ in range(iters))
    return round(meds[int(0.025 * iters)], 2), round(meds[int(0.975 * iters)], 2)


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        grouped[(str(r["workload"]), str(r["config"]))].append(r)

    baselines: dict[str, float] = {}
    for (w, cfg), items in grouped.items():
        if cfg == "B0":
            baselines[w] = statistics.median(float(x["ops_per_s"]) for x in items)

    table: list[dict[str, Any]] = []
    for (w, cfg), items in sorted(grouped.items()):
        ops = [float(x["ops_per_s"]) for x in items]
        p95 = [float(x["p95_us"]) for x in items]
        p99 = [float(x["p99_us"]) for x in items]
        med_ops = round(statistics.median(ops), 2)
        ci_lo, ci_hi = bootstrap_ci_median(ops)
        base = baselines.get(w, 0.0)
        overhead_pct = round(((base - med_ops) / base) * 100.0, 2) if base > 0 else 0.0
        table.append({
            "workload": w,
            "config": cfg,
            "n": len(items),
            "median_ops_per_s": med_ops,
            "ci95_ops_per_s": [ci_lo, ci_hi],
            "overhead_pct": overhead_pct,
            "median_p95_us": round(statistics.median(p95), 2),
            "median_p99_us": round(statistics.median(p99), 2),
            "total_drops": sum(int(x.get("events_dropped", 0)) for x in items),
        })
    return {"summary": table}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze LockScope benchmark raw.jsonl.")
    parser.add_argument("raw_jsonl", type=Path)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    rows = [
        json.loads(line)
        for line in args.raw_jsonl.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    summary = summarize(rows)
    text = json.dumps(summary, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
