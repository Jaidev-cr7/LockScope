#!/usr/bin/env python3
"""Lightweight 1-second-per-cell benchmark smoke test (T5-03 / make bench-smoke).

Captures host environment (`env.json` with `lscpu -e` P-core topology, kernel,
SQLite version), runs a fast smoke sweep across B0/B1/B3/B4/B5, and verifies
event loss and trace storage accounting.
"""

from __future__ import annotations

import json
import os
import platform
import sqlite3
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bench.workloads import CONFIGS, DEFAULT_LIB


def capture_env() -> dict[str, Any]:
    lscpu_out = ""
    try:
        r = subprocess.run(["lscpu", "-e=CPU,CORE,MAXMHZ"], capture_output=True, text=True, check=False)
        lscpu_out = r.stdout.strip()
    except OSError:
        pass

    p_cores: list[int] = []
    max_mhz = 0.0
    parsed: list[tuple[int, float]] = []
    for line in lscpu_out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3:
            try:
                cpu = int(parts[0])
                mhz = float(parts[2].replace(",", "."))
                parsed.append((cpu, mhz))
                if mhz > max_mhz:
                    max_mhz = mhz
            except ValueError:
                pass
    if max_mhz > 0:
        p_cores = [cpu for cpu, mhz in parsed if mhz >= max_mhz * 0.95]

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "python_sqlite": sqlite3.sqlite_version,
        "cpu_count": os.cpu_count(),
        "loadavg_1m": round(os.getloadavg()[0], 2),
        "p_cores_detected": p_cores,
        "max_mhz": max_mhz,
    }


def run_cell(workload: str, config_id: str, duration_s: float, trace_root: Path) -> dict[str, Any]:
    env = os.environ.copy()
    env.update(CONFIGS[config_id])
    run_id = f"{workload}_{config_id}"
    if config_id in ("B3", "B4", "B5"):
        env["LOCKSCOPE_DIR"] = str(trace_root)
        env["LOCKSCOPE_RUN_ID"] = run_id

    res = subprocess.run(
        [
            sys.executable,
            str(ROOT / "bench" / "workloads.py"),
            "--workload",
            workload,
            "--config",
            config_id,
            "--duration",
            str(duration_s),
            "--lib",
            str(DEFAULT_LIB),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"Bench cell {workload}/{config_id} failed rc={res.returncode}:\n{res.stderr}"
        )
    data: dict[str, Any] = json.loads(res.stdout.strip())

    # Measure storage bytes & drops if recording
    if config_id in ("B3", "B4", "B5"):
        tdir = trace_root / run_id
        total_bytes = 0
        total_events = 0
        dropped = 0
        for jf in sorted(tdir.rglob("*.jsonl")):
            total_bytes += jf.stat().st_size
            for line in jf.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                total_events += 1
                rec = json.loads(line)
                if rec.get("t") == "proc_end":
                    dropped += int(rec.get("events_dropped", 0))
        data["trace_bytes"] = total_bytes
        data["trace_events"] = total_events
        data["events_dropped"] = dropped
    return data


def main() -> int:
    if not DEFAULT_LIB.exists():
        print(f"ERROR: {DEFAULT_LIB} not found; run `make ext` first", file=sys.stderr)
        return 2

    env_info = capture_env()
    smoke_workloads = ("W2_single_writer_auto", "W4_mixed_90_10")
    smoke_configs = ("B0", "B1", "B3", "B4", "B5")
    duration_s = float(os.environ.get("LOCKSCOPE_BENCH_SMOKE_S", "0.5"))

    out_dir = ROOT / "bench" / "results" / "smoke"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "env.json").write_text(json.dumps(env_info, indent=2) + "\n", encoding="utf-8")

    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        trace_root = Path(tmp) / "traces"
        trace_root.mkdir()
        for w in smoke_workloads:
            for c in smoke_configs:
                row = run_cell(w, c, duration_s, trace_root)
                results.append(row)
                extra = ""
                if "trace_events" in row:
                    extra = (
                        f"  events={row['trace_events']} drops={row['events_dropped']} "
                        f"bytes={row['trace_bytes']}"
                    )
                print(
                    f"[SMOKE] {w:22s} {c}  ops/s={row['ops_per_s']:9.1f}  "
                    f"p95={row['p95_us']:7.1f}us  p99={row['p99_us']:7.1f}us{extra}"
                )

    (out_dir / "smoke_results.json").write_text(
        json.dumps({"env": env_info, "results": results}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Smoke benchmark complete ({len(results)} cells) -> {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
