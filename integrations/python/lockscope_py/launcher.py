"""Zero-code Python launcher injecting sitecustomize.py + LOCKSCOPE_* env (T4-PY)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import secrets
import subprocess
import sys
from typing import Optional, Sequence

from lockscope_py.driver import find_library


def build_launch_env(
    *,
    trace_dir: Optional[str | Path] = None,
    run_id: Optional[str] = None,
    lib_path: Optional[str | Path] = None,
    base_env: Optional[dict[str, str]] = None,
) -> dict[str, str]:
    """Construct environment variables for zero-code Python SQLite instrumentation."""
    env = dict(base_env if base_env is not None else os.environ)
    pkg_dir = Path(__file__).resolve().parent
    site_dir = pkg_dir / "sitecustomize_dir"
    py_root = pkg_dir.parent

    existing_pp = env.get("PYTHONPATH", "")
    parts = [str(site_dir), str(py_root)]
    if existing_pp:
        parts.append(existing_pp)
    env["PYTHONPATH"] = os.pathsep.join(parts)

    env["LOCKSCOPE_AUTO_INSTALL"] = "1"
    env.setdefault("LOCKSCOPE_MODE", "record")
    env["LOCKSCOPE_DEFAULT_VFS"] = "1"
    if lib_path is not None:
        env["LOCKSCOPE_LIB"] = str(find_library(lib_path))
    else:
        env.setdefault("LOCKSCOPE_LIB", str(find_library()))
    if trace_dir is not None:
        env["LOCKSCOPE_DIR"] = str(Path(trace_dir).resolve())
    env["LOCKSCOPE_RUN_ID"] = run_id or env.get("LOCKSCOPE_RUN_ID") or (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(2)
    )
    return env


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m lockscope_py.launcher",
        description="Run an unmodified Python script with LockScope auto-installed",
    )
    parser.add_argument("--dir", dest="trace_dir", default=None, help="Trace output root directory")
    parser.add_argument("--run-id", default=None, help="Run ID subdirectory")
    parser.add_argument(
        "--lib",
        dest="lib_path",
        default=None,
        help="Path to LockScope native library (liblockscope.so / .dylib / lockscope.dll)",
    )
    parser.add_argument("cmd", nargs=argparse.REMAINDER, help="Script/args to execute after --")
    args = parser.parse_args(list(argv) if argv is not None else None)

    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        sys.stderr.write("error: specify a python script/command after `--`\n")
        return 2

    env = build_launch_env(trace_dir=args.trace_dir, run_id=args.run_id, lib_path=args.lib_path)
    full_cmd = [sys.executable, *cmd] if cmd[0].endswith(".py") or cmd[0] == "-c" else cmd
    proc = subprocess.run(full_cmd, env=env)
    return int(proc.returncode)


if __name__ == "__main__":
    raise SystemExit(main())
