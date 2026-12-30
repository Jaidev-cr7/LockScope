#!/usr/bin/env python3
"""Held-out multi-seed accuracy evaluation for LockScope (Day 5 T5-01).

Runs all 10 positive scenarios (14 variants) and 9 healthy negative workloads
across held-out seeds 10..14 (5 seeds x 23 runs = 115 real SQLite runs) at
scale=1.0 using frozen default AnalyzerConfig thresholds.

Outputs raw JSON to bench/results/accuracy_heldout.json and prints a summary.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
for p in (str(ROOT), str(ROOT / "analyzer")):
    if p not in sys.path:
        sys.path.insert(0, p)

from harness.scenarios import (
    NEGATIVE_SCENARIOS,
    s01_two_writers,
    s02_mt_same_process,
    s03_multi_process,
    s04_long_write,
    s05_idle_txn,
    s06_stale_snapshot,
    s07_wal_ckpt_starvation,
    s08_competing_readers,
    s09_external_holder,
    s10_repeated_ops,
)
from lockscope.classify import analyze_run
from lockscope.config import AnalyzerConfig
from lockscope.evaluate import (
    _build_label_maps,
    _subject_matches_worker,
    evaluate_report,
    load_ground_truth,
)
from lockscope.report import report_to_dict

# 23 runs per seed: 14 positive (all variants) + 9 healthy negatives
SCENARIO_SPECS: list[tuple[str, str, str | None]] = [
    ("s01_rollback", "s01", "rollback"),
    ("s01_wal", "s01", "wal"),
    ("s02_wal", "s02", "wal"),
    ("s03_wal", "s03", "wal"),
    ("s04_wal", "s04", "wal"),
    ("s05_idle_write", "s05", "idle_write"),
    ("s05_unfinalised_cursor", "s05", "unfinalised_cursor"),
    ("s06_wal", "s06", "wal"),
    ("s06_rollback", "s06", "rollback"),
    ("s07_wal", "s07", "wal"),
    ("s08_rollback", "s08", "rollback"),
    ("s08_wal", "s08", "wal"),
    ("s09_wal", "s09", "wal"),
    ("s10_wal", "s10", "wal"),
    ("n1", "n1", None),
    ("n2", "n2", None),
    ("n3", "n3", None),
    ("n4", "n4", None),
    ("n5", "n5", None),
    ("n6", "n6", None),
    ("n7", "n7", None),
    ("n8", "n8", None),
    ("n9", "n9", None),
]

_POS_MAP = {
    "s01": s01_two_writers.run,
    "s02": s02_mt_same_process.run,
    "s03": s03_multi_process.run,
    "s04": s04_long_write.run,
    "s05": s05_idle_txn.run,
    "s06": s06_stale_snapshot.run,
    "s07": s07_wal_ckpt_starvation.run,
    "s08": s08_competing_readers.run,
    "s09": s09_external_holder.run,
    "s10": s10_repeated_ops.run,
}


def _run_one(scenario_key: str, scen_id: str, variant: str | None, seed: int, scale: float) -> dict[str, Any]:
    """Execute one scenario run, analyze with frozen default AnalyzerConfig, and score."""
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=f"ls_eval_{scenario_key}_s{seed}_") as tmp:
        out_dir = Path(tmp)
        if scen_id in _POS_MAP:
            rd = _POS_MAP[scen_id](out_dir, seed=seed, variant=variant, scale=scale)
        else:
            rd = NEGATIVE_SCENARIOS[scen_id](out_dir, seed=seed, scale=scale)

        cfg = AnalyzerConfig()  # FROZEN defaults — zero tuning
        trace_dir = rd / "traces"
        gt_path = rd / "ground_truth.jsonl"

        report = analyze_run(trace_dir, config=cfg)
        ev = evaluate_report(report, gt_path)
        rdict = report_to_dict(report)

        # Confidence calibration: inspect all non-transient findings
        gt_records = load_ground_truth(gt_path)
        worker_to_label, worker_to_pid = _build_label_maps(gt_records, rdict)
        expect_waits = [r for r in gt_records if r.get("t") == "gt_expect_wait"]

        cal_records: list[dict[str, Any]] = []
        for f in rdict.get("findings", []):
            cls = str(f.get("classification", ""))
            if cls == "transient_contention":
                continue
            conf_obj = f.get("confidence", {})
            conf_level = str(conf_obj.get("level", "low"))
            victims = f.get("subjects", {}).get("victims", [])
            matched_gt_cause = False
            for exp in expect_waits:
                exp_victim = str(exp["victim"])
                exp_cause = str(exp["cause"])
                if cls == exp_cause and any(
                    _subject_matches_worker(v, exp_victim, worker_to_label, worker_to_pid)
                    for v in victims
                ):
                    matched_gt_cause = True
                    break
            cal_records.append({
                "level": conf_level,
                "classification": cls,
                "severity": f.get("severity"),
                "matched_gt_cause": matched_gt_cause,
            })

        elapsed_s = round(time.monotonic() - t0, 3)
        return {
            "scenario_key": scenario_key,
            "scenario": ev.scenario or scenario_key,
            "variant": variant,
            "seed": seed,
            "elapsed_s": elapsed_s,
            "expected_waits": ev.expected_waits,
            "matched_blockers_exact": ev.matched_blockers_exact,
            "matched_blockers_partial": ev.matched_blockers_partial,
            "matched_causes": ev.matched_causes,
            "false_blames": ev.false_blames,
            "total_warning_findings": ev.total_warning_findings,
            "is_healthy_run": ev.is_healthy_run,
            "healthy_alarmed": ev.healthy_alarmed,
            "model_divergence": int(report.replay.model_divergence),
            "dropped_events": int(report.trace.integrity.dropped),
            "merged_events": len(report.merged.events),
            "confusion_matrix": ev.confusion_matrix,
            "details": ev.details,
            "calibration_records": cal_records,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Held-out multi-seed accuracy evaluation.")
    parser.add_argument("--seeds", default="10,11,12,13,14", help="Comma-separated held-out seeds")
    parser.add_argument("--scale", type=float, default=1.0, help="Scenario duration scale")
    parser.add_argument("--workers", type=int, default=4, help="Parallel worker processes")
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "bench" / "results" / "accuracy_heldout.json",
        help="Output JSON path",
    )
    args = parser.parse_args(argv)

    seeds = [int(s.strip()) for s in args.seeds.split(",") if s.strip()]
    jobs = [
        (key, scen_id, variant, seed)
        for seed in seeds
        for (key, scen_id, variant) in SCENARIO_SPECS
    ]
    total_jobs = len(jobs)
    print(f"Running {total_jobs} held-out evaluations (seeds={seeds}, scale={args.scale}, workers={args.workers})...")
    t_start = time.monotonic()

    results: list[dict[str, Any]] = []
    done = 0
    if args.workers <= 1:
        for key, scen_id, variant, seed in jobs:
            res = _run_one(key, scen_id, variant, seed, args.scale)
            results.append(res)
            done += 1
            status = "OK"
            if res["model_divergence"] > 0 or res["dropped_events"] > 0:
                status = "WARN"
            if res["is_healthy_run"] and res["healthy_alarmed"]:
                status = "ALARM"
            elif not res["is_healthy_run"] and (
                res["matched_blockers_exact"] < res["expected_waits"]
                or res["matched_causes"] < res["expected_waits"]
            ):
                status = "MISS"
            print(f"[{done:3d}/{total_jobs}] {key:22s} seed={seed} ({res['elapsed_s']:5.2f}s) {status}", flush=True)
    else:
        with ProcessPoolExecutor(max_workers=args.workers) as pool:
            fut_map = {
                pool.submit(_run_one, key, scen_id, variant, seed, args.scale): (key, seed)
                for (key, scen_id, variant, seed) in jobs
            }
            for fut in as_completed(fut_map):
                key, seed = fut_map[fut]
                res = fut.result()
                results.append(res)
                done += 1
                status = "OK"
                if res["model_divergence"] > 0 or res["dropped_events"] > 0:
                    status = "WARN"
                if res["is_healthy_run"] and res["healthy_alarmed"]:
                    status = "ALARM"
                elif not res["is_healthy_run"] and (
                    res["matched_blockers_exact"] < res["expected_waits"]
                    or res["matched_causes"] < res["expected_waits"]
                ):
                    status = "MISS"
                print(f"[{done:3d}/{total_jobs}] {key:22s} seed={seed} ({res['elapsed_s']:5.2f}s) {status}", flush=True)

    # Sort deterministically by (seed, scenario_key)
    order_idx = {k: i for i, (k, _, _) in enumerate(SCENARIO_SPECS)}
    results.sort(key=lambda r: (r["seed"], order_idx.get(r["scenario_key"], 999)))

    # Aggregate pooled metrics
    total_exp = sum(r["expected_waits"] for r in results)
    total_exact = sum(r["matched_blockers_exact"] for r in results)
    total_partial = sum(r["matched_blockers_partial"] for r in results)
    total_cause = sum(r["matched_causes"] for r in results)
    total_false = sum(r["false_blames"] for r in results)
    total_warn = sum(r["total_warning_findings"] for r in results)
    healthy_runs = [r for r in results if r["is_healthy_run"]]
    healthy_alarms = sum(1 for r in healthy_runs if r["healthy_alarmed"])
    total_div = sum(r["model_divergence"] for r in results)
    total_dropped = sum(r["dropped_events"] for r in results)
    total_events = sum(r["merged_events"] for r in results)

    cm: dict[str, dict[str, int]] = {}
    for r in results:
        for exp_c, preds in r["confusion_matrix"].items():
            row = cm.setdefault(exp_c, {})
            for pred_c, cnt in preds.items():
                row[pred_c] = row.get(pred_c, 0) + cnt

    # Confidence calibration table
    cal_table: dict[str, dict[str, Any]] = {
        lvl: {"total_findings": 0, "matched_gt_cause": 0, "accuracy": None}
        for lvl in ("high", "medium", "low")
    }
    for r in results:
        for crec in r["calibration_records"]:
            lvl = crec["level"]
            if lvl not in cal_table:
                cal_table[lvl] = {"total_findings": 0, "matched_gt_cause": 0, "accuracy": None}
            cal_table[lvl]["total_findings"] += 1
            if crec["matched_gt_cause"]:
                cal_table[lvl]["matched_gt_cause"] += 1
    for lvl, row in cal_table.items():
        tot = row["total_findings"]
        row["accuracy"] = round(row["matched_gt_cause"] / tot, 4) if tot > 0 else None

    # Per-scenario breakdown
    per_scenario: dict[str, dict[str, Any]] = {}
    for key, _, _ in SCENARIO_SPECS:
        sruns = [r for r in results if r["scenario_key"] == key]
        s_exp = sum(r["expected_waits"] for r in sruns)
        s_exact = sum(r["matched_blockers_exact"] for r in sruns)
        s_partial = sum(r["matched_blockers_partial"] for r in sruns)
        s_cause = sum(r["matched_causes"] for r in sruns)
        s_false = sum(r["false_blames"] for r in sruns)
        s_warn = sum(r["total_warning_findings"] for r in sruns)
        s_healthy = [r for r in sruns if r["is_healthy_run"]]
        s_halarms = sum(1 for r in s_healthy if r["healthy_alarmed"])
        s_div = sum(r["model_divergence"] for r in sruns)
        s_drop = sum(r["dropped_events"] for r in sruns)
        per_scenario[key] = {
            "runs": len(sruns),
            "expected_waits": s_exp,
            "matched_blockers_exact": s_exact,
            "matched_blockers_partial": s_partial,
            "matched_causes": s_cause,
            "blocker_exact_accuracy": round((s_exact / s_exp) if s_exp else 1.0, 4),
            "blocker_partial_accuracy": round((s_partial / s_exp) if s_exp else 1.0, 4),
            "cause_accuracy": round((s_cause / s_exp) if s_exp else 1.0, 4),
            "false_blames": s_false,
            "total_warning_findings": s_warn,
            "false_blame_rate": round((s_false / s_warn) if s_warn else 0.0, 4),
            "healthy_runs": len(s_healthy),
            "healthy_alarms": s_halarms,
            "healthy_run_alarm_rate": round((s_halarms / len(s_healthy)) if s_healthy else 0.0, 4),
            "model_divergence": s_div,
            "dropped_events": s_drop,
        }

    total_wall_s = round(time.monotonic() - t_start, 2)
    payload: dict[str, Any] = {
        "meta": {
            "seeds": seeds,
            "scale": args.scale,
            "runs_per_seed": len(SCENARIO_SPECS),
            "total_runs": len(results),
            "wall_time_s": total_wall_s,
            "config": {
                "min_wait_ms": AnalyzerConfig().min_wait_ms,
                "long_write_ms": AnalyzerConfig().long_write_ms,
                "idle_ms": AnalyzerConfig().idle_ms,
                "idle_report_ms": AnalyzerConfig().idle_report_ms,
                "ckpt_reader_ms": AnalyzerConfig().ckpt_reader_ms,
                "snapshot_release_ms": AnalyzerConfig().snapshot_release_ms,
            },
        },
        "pooled": {
            "runs_evaluated": len(results),
            "expected_waits": total_exp,
            "matched_blockers_exact": total_exact,
            "matched_blockers_partial": total_partial,
            "matched_causes": total_cause,
            "blocker_exact_accuracy": round((total_exact / total_exp) if total_exp else 1.0, 4),
            "blocker_partial_accuracy": round((total_partial / total_exp) if total_exp else 1.0, 4),
            "cause_accuracy": round((total_cause / total_exp) if total_exp else 1.0, 4),
            "false_blames": total_false,
            "total_warning_findings": total_warn,
            "false_blame_rate": round((total_false / total_warn) if total_warn else 0.0, 4),
            "healthy_runs": len(healthy_runs),
            "healthy_alarms": healthy_alarms,
            "healthy_run_alarm_rate": round((healthy_alarms / len(healthy_runs)) if healthy_runs else 0.0, 4),
            "total_model_divergence": total_div,
            "total_dropped_events": total_dropped,
            "total_merged_events": total_events,
        },
        "confidence_calibration": cal_table,
        "confusion_matrix": cm,
        "per_scenario": per_scenario,
        "runs": results,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    # Print summary table
    p = payload["pooled"]
    print("\n" + "=" * 78)
    print("LOCKSCOPE HELD-OUT MULTI-SEED EVALUATION SUMMARY")
    print("=" * 78)
    print(f"Seeds: {seeds} | Runs: {p['runs_evaluated']} | Wall time: {total_wall_s:.1f}s")
    print(f"Expected waits:           {p['expected_waits']}")
    print(f"Exact blocker accuracy:   {p['matched_blockers_exact']}/{p['expected_waits']} ({p['blocker_exact_accuracy']*100:.2f}%)")
    print(f"Partial blocker accuracy: {p['matched_blockers_partial']}/{p['expected_waits']} ({p['blocker_partial_accuracy']*100:.2f}%)")
    print(f"Cause accuracy:           {p['matched_causes']}/{p['expected_waits']} ({p['cause_accuracy']*100:.2f}%)")
    print(f"False blames:             {p['false_blames']}/{p['total_warning_findings']} ({p['false_blame_rate']*100:.2f}%)")
    print(f"Healthy-run alarm rate:   {p['healthy_alarms']}/{p['healthy_runs']} ({p['healthy_run_alarm_rate']*100:.2f}%)")
    print(f"Total model_divergence:   {p['total_model_divergence']}")
    print(f"Total dropped events:     {p['total_dropped_events']}")
    print("\nConfidence Calibration:")
    for lvl in ("high", "medium", "low"):
        c = cal_table[lvl]
        acc_s = f"{c['accuracy']*100:.1f}%" if c["accuracy"] is not None else "N/A"
        print(f"  {lvl:8s}: {c['matched_gt_cause']:3d}/{c['total_findings']:3d} ({acc_s})")
    print("\nPer-Scenario Breakdown:")
    print(f"  {'Scenario':24s} {'Runs':>4s} {'Exp':>4s} {'Exact':>7s} {'Part':>7s} {'Cause':>7s} {'FB':>4s} {'HAlm':>4s} {'Div':>4s} {'Drop':>4s}")
    for key, row in per_scenario.items():
        print(
            f"  {key:24s} {row['runs']:4d} {row['expected_waits']:4d} "
            f"{row['blocker_exact_accuracy']*100:6.1f}% {row['blocker_partial_accuracy']*100:6.1f}% "
            f"{row['cause_accuracy']*100:6.1f}% {row['false_blames']:4d} "
            f"{row['healthy_alarms']:4d} {row['model_divergence']:4d} {row['dropped_events']:4d}"
        )
    print(f"\nSaved raw JSON -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
