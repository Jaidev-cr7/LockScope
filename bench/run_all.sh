#!/usr/bin/env bash
set -euo pipefail

# LockScope Full Benchmark Suite Driver (Day 5 — T5-04)
# Enforces quiet-machine load-average guard, P-core CPU pinning via taskset,
# and ABBA configuration ordering to avoid thermal/frequency drift bias.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${ROOT_DIR}/bench/results/${STAMP}"
REPS="${LOCKSCOPE_BENCH_REPS:-10}"
DURATION_S="${LOCKSCOPE_BENCH_DURATION_S:-5}"
PIN_CPUS="${LOCKSCOPE_BENCH_CPUS:-0-7}"
MAX_LOAD="${LOCKSCOPE_BENCH_MAX_LOAD:-1.0}"

# 1. Load-average guard (BENCHMARK_PLAN.md / RISKS.md R-HUMAN-1)
LOAD1="$(awk '{print $1}' /proc/loadavg)"
if awk -v l="${LOAD1}" -v m="${MAX_LOAD}" 'BEGIN { exit !(l > m) }'; then
  echo "ERROR: 1-min load average (${LOAD1}) exceeds threshold (${MAX_LOAD})." >&2
  echo "Stop background workloads or override with LOCKSCOPE_BENCH_MAX_LOAD." >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
echo "Writing benchmark results to ${OUT_DIR} (reps=${REPS}, dur=${DURATION_S}s, cpus=${PIN_CPUS})"

# 2. Capture host environment
PYTHONPATH="${ROOT_DIR}" python3 -c "
import json
from bench.run_smoke import capture_env
print(json.dumps(capture_env(), indent=2))
" > "${OUT_DIR}/env.json"

WORKLOADS=(
  W1_read_only
  W2_single_writer_auto
  W3_batched_writes
  W4_mixed_90_10
  W5_high_contention_8w
  W6_readers_plus_ckpt
)

# ABBA ordering per repetition to cancel drift
CONFIG_ORDER_FWD=(B0 B1 B3 B4 B5)
CONFIG_ORDER_REV=(B5 B4 B3 B1 B0)

RAW_JSONL="${OUT_DIR}/raw.jsonl"
: > "${RAW_JSONL}"

for rep in $(seq 1 "${REPS}"); do
  if (( rep % 2 == 1 )); then
    ORDER=("${CONFIG_ORDER_FWD[@]}")
  else
    ORDER=("${CONFIG_ORDER_REV[@]}")
  fi
  for w in "${WORKLOADS[@]}"; do
    for cfg in "${ORDER[@]}"; do
      TRACE_TMP="$(mktemp -d)"
      LINE="$(PYTHONPATH="${ROOT_DIR}" taskset -c "${PIN_CPUS}" python3 -c "
import json
from pathlib import Path
from bench.run_smoke import run_cell
row = run_cell('${w}', '${cfg}', ${DURATION_S}, Path('${TRACE_TMP}'))
row['rep'] = ${rep}
print(json.dumps(row))
")"
      echo "${LINE}" >> "${RAW_JSONL}"
      rm -rf "${TRACE_TMP}"
    done
  done
  echo "Completed repetition ${rep}/${REPS}"
done

PYTHONPATH="${ROOT_DIR}" python3 "${ROOT_DIR}/bench/analyze_results.py" "${RAW_JSONL}" --out "${OUT_DIR}/summary.json"
echo "Done. Results in ${OUT_DIR}"
