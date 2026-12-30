#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PYTHON="${PYTHON:-python3}"
LIB="$ROOT/build/liblockscope.so"
SAMPLE_TRACE="$ROOT/examples/traces/wal_ckpt_starvation/traces"
JAVA_JAR="$ROOT/integrations/java/lib/sqlite-jdbc-3.55.0.0.jar"

if [ ! -f "$LIB" ]; then
  echo "ERROR: $LIB not found; run 'make ext' first." >&2
  exit 1
fi

run_lockscope() {
  PYTHONPATH="$ROOT/analyzer${PYTHONPATH:+:$PYTHONPATH}" "$PYTHON" -m lockscope "$@"
}

echo "================================================================"
echo "LockScope End-to-End Demo"
echo "================================================================"

echo ""
echo "[1/3] Analyzing shipped sample trace: wal_ckpt_starvation"
echo "----------------------------------------------------------------"
echo ">>> lockscope analyze $SAMPLE_TRACE"
rc=0
run_lockscope analyze "$SAMPLE_TRACE" || rc=$?
if [ "$rc" -gt 1 ]; then
  echo "ERROR: lockscope analyze failed with exit code $rc" >&2
  exit "$rc"
fi

echo ""
echo ">>> lockscope blockers $SAMPLE_TRACE"
run_lockscope blockers "$SAMPLE_TRACE"

echo ""
echo ">>> lockscope explain $SAMPLE_TRACE"
run_lockscope explain "$SAMPLE_TRACE"

echo ""
echo ">>> lockscope missing $SAMPLE_TRACE"
run_lockscope missing "$SAMPLE_TRACE"

echo ""
echo "[2/3] Live Python 2-thread contention demo (integrations/python)"
echo "----------------------------------------------------------------"
PYTHONPATH="$ROOT/analyzer:$ROOT/integrations/python${PYTHONPATH:+:$PYTHONPATH}" \
  LOCKSCOPE_LIB="$LIB" \
  "$PYTHON" "$ROOT/integrations/python/examples/py_demo.py"

echo ""
echo "[3/3] Live Java TwoThreadDemo (integrations/java)"
echo "----------------------------------------------------------------"
if command -v java >/dev/null 2>&1 && command -v javac >/dev/null 2>&1 && [ -f "$JAVA_JAR" ]; then
  bash "$ROOT/integrations/java/run.sh" --demo
else
  echo "Skipping Java demo (requires java, javac, and $JAVA_JAR)."
fi

echo ""
echo "================================================================"
echo "LockScope Demo Complete"
echo "================================================================"
