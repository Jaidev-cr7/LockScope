#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
JAVA_DIR="$ROOT/integrations/java"
JAR="$JAVA_DIR/lib/sqlite-jdbc-3.55.0.0.jar"
OUT="$JAVA_DIR/build"

if [ -n "${LOCKSCOPE_LIB:-}" ] && [ -f "$LOCKSCOPE_LIB" ]; then
  LIB="$LOCKSCOPE_LIB"
elif [ "$(uname -s)" = "Darwin" ] && [ -f "$ROOT/build/liblockscope.dylib" ]; then
  LIB="$ROOT/build/liblockscope.dylib"
elif [ -f "$ROOT/build/liblockscope.so" ]; then
  LIB="$ROOT/build/liblockscope.so"
elif [ -f "$ROOT/build/liblockscope.dylib" ]; then
  LIB="$ROOT/build/liblockscope.dylib"
else
  LIB="$ROOT/build/liblockscope.so"
fi

if [ ! -f "$JAR" ]; then
  bash "$JAVA_DIR/fetch-driver.sh"
fi

if [ ! -f "$LIB" ]; then
  echo "ERROR: $LIB not found; run 'make ext' or CMake build first" >&2
  exit 1
fi

mkdir -p "$OUT"
javac -cp "$JAR" -d "$OUT" \
  "$JAVA_DIR/src/com/lockscope/LockScope.java" \
  "$JAVA_DIR/examples/TwoThreadDemo.java" \
  "$JAVA_DIR/examples/TwoJvmDemo.java" \
  "$JAVA_DIR/examples/VirtualThreadDemo.java"

CP="$OUT:$JAR"

MODE="${1:---test}"

if [ "$MODE" = "--demo" ]; then
  TD="$(mktemp -d /tmp/ls_java_demo_XXXXXX)"
  trap 'rm -rf "$TD"' EXIT
  LOCKSCOPE_MODE=record LOCKSCOPE_DIR="$TD/traces" LOCKSCOPE_RUN_ID=demo \
    java -cp "$CP" TwoThreadDemo "$LIB" "$TD/demo.db" true
  echo ""
  echo "=== lockscope analyze ==="
  PYTHONPATH="$ROOT/analyzer" python3 -m lockscope analyze "$TD/traces/demo" || true
  echo ""
  echo "=== lockscope explain ==="
  PYTHONPATH="$ROOT/analyzer" python3 -m lockscope explain "$TD/traces/demo"
  exit 0
fi

if [ "$MODE" = "--test" ]; then
  TD="$(mktemp -d /tmp/ls_java_test_XXXXXX)"
  trap 'rm -rf "$TD"' EXIT

  echo "=== [1/4] TwoThreadDemo (URI ?vfs=lockscope mode, LOCKSCOPE_DEFAULT_VFS=0) ==="
  LOCKSCOPE_MODE=record LOCKSCOPE_DIR="$TD/traces" LOCKSCOPE_RUN_ID=two_thread \
    LOCKSCOPE_DEFAULT_VFS=0 \
    java -cp "$CP" TwoThreadDemo "$LIB" "$TD/t1.db" true

  PYTHONPATH="$ROOT/analyzer" python3 - "$TD/traces/two_thread" <<'PY'
import json, subprocess, sys
trace_dir = sys.argv[1]
r = subprocess.run(
    [sys.executable, "-m", "lockscope", "analyze", trace_dir, "--format", "json"],
    capture_output=True, text=True,
)
assert r.returncode in (0, 1), f"rc={r.returncode} stderr={r.stderr}"
rep = json.loads(r.stdout)
assert rep["integrity"]["model_divergence"] == 0, f"model_divergence={rep['integrity']['model_divergence']}"
assert len(rep["waits"]) >= 1, f"expected >=1 wait, got {rep['waits']}"
lwt = [f for f in rep["findings"] if f["classification"] == "long_write_transaction"]
assert lwt, f"expected long_write_transaction finding, got {[f['classification'] for f in rep['findings']]}"
blocker_tags = {
    b["holder"].get("tag")
    for w in rep["waits"]
    for b in w.get("blockers", [])
}
assert "java-writer-A" in blocker_tags, f"expected java-writer-A in blocker_tags={blocker_tags}"
print(f"PASS [1/4]: waits={len(rep['waits'])} model_divergence=0 findings={[f['classification'] for f in rep['findings']]} blockers={sorted(blocker_tags)}")
PY

  echo "=== [2/4] TwoJvmDemo (2 separate JVMs, LOCKSCOPE_DEFAULT_VFS=1) ==="
  LOCKSCOPE_MODE=record LOCKSCOPE_DIR="$TD/traces" LOCKSCOPE_RUN_ID=two_jvm \
    LOCKSCOPE_DEFAULT_VFS=1 \
    java -cp "$CP" TwoJvmDemo "$LIB" "$TD/t2.db"

  PYTHONPATH="$ROOT/analyzer" python3 - "$TD/traces/two_jvm" <<'PY'
import json, subprocess, sys
trace_dir = sys.argv[1]
r = subprocess.run(
    [sys.executable, "-m", "lockscope", "analyze", trace_dir, "--format", "json"],
    capture_output=True, text=True,
)
assert r.returncode in (0, 1), f"rc={r.returncode} stderr={r.stderr}"
rep = json.loads(r.stdout)
procs = rep["inputs"]["processes"]
proc_ids = {p["proc_id"] for p in procs}
assert len(proc_ids) == 2, f"expected 2 distinct proc_ids, got {proc_ids}"
assert rep["integrity"]["model_divergence"] == 0, f"model_divergence={rep['integrity']['model_divergence']}"
assert len(rep["waits"]) >= 1, f"expected >=1 wait, got {rep['waits']}"
blocker_tags = {
    b["holder"].get("tag")
    for w in rep["waits"]
    for b in w.get("blockers", [])
}
assert "jvm-holder" in blocker_tags, f"expected jvm-holder in blocker_tags={blocker_tags}"
print(f"PASS [2/4]: procs={len(proc_ids)} waits={len(rep['waits'])} model_divergence=0 blockers={sorted(blocker_tags)}")
PY

  echo "=== [3/4] Verify both URI mode (?vfs=lockscope) and LOCKSCOPE_DEFAULT_VFS=1 ==="
  LOCKSCOPE_MODE=record LOCKSCOPE_DIR="$TD/traces" LOCKSCOPE_RUN_ID=default_vfs \
    LOCKSCOPE_DEFAULT_VFS=1 \
    java -cp "$CP" TwoThreadDemo "$LIB" "$TD/t3.db" false

  PYTHONPATH="$ROOT/analyzer" python3 - "$TD/traces/default_vfs" <<'PY'
import json, subprocess, sys
trace_dir = sys.argv[1]
r = subprocess.run(
    [sys.executable, "-m", "lockscope", "analyze", trace_dir, "--format", "json"],
    capture_output=True, text=True,
)
assert r.returncode in (0, 1), f"rc={r.returncode} stderr={r.stderr}"
rep = json.loads(r.stdout)
assert rep["integrity"]["model_divergence"] == 0
assert len(rep["waits"]) >= 1
print(f"PASS [3/4]: LOCKSCOPE_DEFAULT_VFS=1 waits={len(rep['waits'])} model_divergence=0")
PY

  echo "=== [4/4] VirtualThreadDemo (Java 21 virtual threads, connId attribution & model_divergence == 0) ==="
  LOCKSCOPE_MODE=record LOCKSCOPE_DIR="$TD/traces" LOCKSCOPE_RUN_ID=virtual_threads \
    LOCKSCOPE_DEFAULT_VFS=0 \
    java -Djdk.virtualThreadScheduler.parallelism=4 -cp "$CP" VirtualThreadDemo "$LIB" "$TD/t4.db" true

  PYTHONPATH="$ROOT/analyzer" python3 - "$TD/traces/virtual_threads" <<'PY'
import json, subprocess, sys
trace_dir = sys.argv[1]
r = subprocess.run(
    [sys.executable, "-m", "lockscope", "analyze", trace_dir, "--format", "json"],
    capture_output=True, text=True,
)
assert r.returncode in (0, 1), f"rc={r.returncode} stderr={r.stderr}"
rep = json.loads(r.stdout)
assert rep["integrity"]["model_divergence"] == 0, f"model_divergence={rep['integrity']['model_divergence']}"
assert len(rep["waits"]) >= 1, f"expected >=1 wait, got {rep['waits']}"
blocker_tags = {
    b["holder"].get("tag")
    for w in rep["waits"]
    for b in w.get("blockers", [])
}
assert "vt-holder" in blocker_tags, f"expected vt-holder in blocker_tags={blocker_tags}"
print(f"PASS [4/4]: VirtualThreadDemo waits={len(rep['waits'])} model_divergence=0 blockers={sorted(blocker_tags)}")
PY

  echo "ALL JAVA INTEGRATION TESTS PASS"
  exit 0
fi

echo "Unknown mode: $MODE (use --test or --demo)" >&2
exit 1
