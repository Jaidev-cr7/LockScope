#!/usr/bin/env python3
"""CLI runner for LockScope ground-truth scenarios (`S01`–`S10`, `N1`–`N9`).

Usage:
    python3 harness/run_scenarios.py --scenarios all --seed 1 --out-dir /tmp/ls_runs
    python3 harness/run_scenarios.py --scenarios s01,s05,s07 --seed 2 --out-dir /tmp/ls_runs
    python3 harness/run_scenarios.py --scenarios neg --seed 1 --out-dir /tmp/ls_runs
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (str(ROOT), str(ROOT / "analyzer")):
    if p not in sys.path:
        sys.path.insert(0, p)

from harness.scenarios import ALL_SCENARIOS, NEGATIVE_SCENARIOS, POSITIVE_SCENARIOS


def _resolve_selection(spec: str) -> list[str]:
    key = spec.strip().lower()
    if key == "all":
        return list(ALL_SCENARIOS.keys())
    if key == "pos":
        return list(POSITIVE_SCENARIOS.keys())
    if key == "neg":
        return list(NEGATIVE_SCENARIOS.keys())
    names = [s.strip().lower() for s in spec.split(",") if s.strip()]
    unknown = [n for n in names if n not in ALL_SCENARIOS]
    if unknown:
        raise ValueError(f"Unknown scenario(s): {unknown}. Valid: {sorted(ALL_SCENARIOS)}")
    return names


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run LockScope ground-truth scenarios.")
    parser.add_argument(
        "--scenarios",
        default="all",
        help="Comma-separated scenario IDs (s01..s10, n1..n9), or 'all', 'pos', 'neg'",
    )
    parser.add_argument("--seed", type=int, default=1, help="Deterministic seed")
    parser.add_argument("--out-dir", type=Path, default=Path("/tmp/lockscope_scenarios"))
    parser.add_argument("--variant", default=None, help="Optional variant override")
    parser.add_argument("--scale", type=float, default=1.0, help="Duration scale factor")
    args = parser.parse_args(argv)

    selected = _resolve_selection(args.scenarios)
    args.out_dir.mkdir(parents=True, exist_ok=True)

    t0 = time.monotonic()
    for name in selected:
        fn = ALL_SCENARIOS[name]
        st = time.monotonic()
        kwargs: dict[str, object] = {"seed": args.seed, "scale": args.scale}
        if args.variant is not None:
            kwargs["variant"] = args.variant
        run_dir = fn(args.out_dir, **kwargs)
        dt = time.monotonic() - st
        print(f"[OK] {name:4s} ({dt:5.2f}s) -> {run_dir}")

    print(f"Completed {len(selected)} scenario(s) in {time.monotonic() - t0:.2f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
