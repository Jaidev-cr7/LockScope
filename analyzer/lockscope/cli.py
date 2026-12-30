"""Command-line interface for LockScope (ARCHITECTURE.md §17, T3-06)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from typing import Optional, Sequence

from lockscope.classify import AnalysisReport, analyze_run
from lockscope.config import AnalyzerConfig
from lockscope.evaluate import evaluate_run_dir, evaluate_suite
from lockscope.ingest import IngestError, validate_trace_file
from lockscope.merge import MergeError
from lockscope.recover import RingRecoverError, recover_ring_file, recover_run_dir
from lockscope.report import (
    export_chrome_trace,
    export_csv,
    format_analyze_text,
    format_blockers_text,
    format_chains_text,
    format_db_text,
    format_explain_text,
    format_missing_text,
    format_timeline_text,
    report_to_json,
)
from lockscope.sampler import LockSampler
from lockscope.ui_server import serve_ui


def _parse_duration_ms(val: str) -> float:
    s = val.strip().lower()
    if s.endswith("ms"):
        return float(s[:-2])
    if s.endswith("s"):
        return float(s[:-1]) * 1000.0
    return float(s)


def _exit_code_for_report(report: AnalysisReport, *, strict: bool = False) -> int:
    integ = report.trace.integrity
    if strict and (integ.dropped > 0 or integ.model_divergence > 0 or len(integ.blind_windows) > 0):
        return 3
    has_warn = any(f.severity in ("warning", "critical") for f in report.findings)
    return 1 if has_warn else 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    cfg = AnalyzerConfig()
    if args.min_wait_ms is not None:
        cfg.min_wait_ms = float(args.min_wait_ms)
    report = analyze_run(
        args.inputs,
        config=cfg,
        use_os=not args.no_os,
        db_filter=args.db,
    )
    out_str = report_to_json(report) if args.format == "json" else format_analyze_text(report)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if args.format == "text" and out_path.suffix == ".json":
            out_path.write_text(report_to_json(report), encoding="utf-8")
            sys.stdout.write(out_str)
        else:
            out_path.write_text(out_str, encoding="utf-8")
    else:
        sys.stdout.write(out_str)
    return _exit_code_for_report(report, strict=args.strict)


def _cmd_db(args: argparse.Namespace) -> int:
    report = analyze_run(args.inputs)
    sys.stdout.write(format_db_text(report))
    return 0


def _cmd_blockers(args: argparse.Namespace) -> int:
    report = analyze_run(args.inputs)
    sys.stdout.write(format_blockers_text(report, top=args.top))
    return 0


def _cmd_chains(args: argparse.Namespace) -> int:
    report = analyze_run(args.inputs)
    sys.stdout.write(format_chains_text(report, at_ns=args.at, dot=args.dot))
    return 0


def _cmd_timeline(args: argparse.Namespace) -> int:
    report = analyze_run(args.inputs)
    sys.stdout.write(
        format_timeline_text(
            report,
            conn_filter=args.conn,
            from_ns=args.from_ns,
            to_ns=args.to_ns,
            locks_only=args.locks_only,
        )
    )
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    report = analyze_run(args.inputs)
    sys.stdout.write(format_explain_text(report, finding_id=args.finding_id))
    return 0


def _cmd_missing(args: argparse.Namespace) -> int:
    report = analyze_run(args.inputs)
    sys.stdout.write(format_missing_text(report))
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    report = analyze_run(args.inputs)
    if args.format == "json":
        text = report_to_json(report)
    elif args.format == "csv":
        text = export_csv(report)
    elif args.format == "chrome-trace":
        text = export_chrome_trace(report)
    else:
        raise ValueError(f"unknown export format: {args.format}")
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def _cmd_recover(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if target.is_file():
        out_path, count = recover_ring_file(target)
        sys.stdout.write(f"Recovered {count} event(s) -> {out_path}\n")
    elif target.is_dir():
        results = recover_run_dir(target)
        if not results:
            sys.stdout.write("No proc-*.ring files found.\n")
        for out_path, count in results:
            sys.stdout.write(f"Recovered {count} event(s) -> {out_path}\n")
    else:
        sys.stderr.write(f"error: path not found: {target}\n")
        return 2
    return 0


def _cmd_sample(args: argparse.Namespace) -> int:
    interval_ms = _parse_duration_ms(args.interval)
    sampler = LockSampler(args.db)
    out_path = Path(args.out) if args.out else Path("os-sampler.jsonl")
    written = sampler.poll_loop(
        out_path,
        interval_ms=interval_ms,
        duration_s=args.duration,
        max_records=args.max_records,
    )
    sys.stdout.write(f"Wrote {written} os_snapshot record(s) to {out_path}\n")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        sys.stderr.write("error: no command specified after `lockscope run`\n")
        return 2
    env = dict(os.environ)
    env.setdefault("LOCKSCOPE_MODE", "record")
    if args.dir:
        env["LOCKSCOPE_DIR"] = str(Path(args.dir).resolve())
    run_id = args.run_id or (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(2)
    )
    env["LOCKSCOPE_RUN_ID"] = run_id
    env.setdefault("LOCKSCOPE_DEFAULT_VFS", "1")
    proc = subprocess.run(cmd, env=env)
    return int(proc.returncode)


def _cmd_evaluate(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if args.ground_truth or (target / "ground_truth.jsonl").exists():
        res = evaluate_run_dir(target, gt_path=args.ground_truth, report_path=args.report)
        payload = res.to_dict()
    else:
        payload = evaluate_suite(target)
    if args.format == "json":
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write(
            f"Evaluation — blocker_exact={payload['blocker_exact_accuracy']:.2%} "
            f"blocker_partial={payload['blocker_partial_accuracy']:.2%} "
            f"cause={payload['cause_accuracy']:.2%} "
            f"false_blame={payload['false_blame_rate']:.2%} "
            f"healthy_alarm={payload['healthy_run_alarm_rate']:.2%}\n"
        )
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    all_ok = True
    for fpath in args.files:
        errs = validate_trace_file(fpath)
        if errs:
            all_ok = False
            for err in errs:
                sys.stderr.write(f"INVALID: {err}\n")
        else:
            sys.stdout.write(f"OK: {fpath}\n")
    return 0 if all_ok else 1


def _cmd_ui(args: argparse.Namespace) -> int:
    return serve_ui(args.trace_dir, port=args.port, open_browser=not args.no_open)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lockscope", description="LockScope SQLite lock contention analyzer")
    sub = parser.add_subparsers(dest="command", required=True)

    p_an = sub.add_parser("analyze", help="Analyze a trace directory or JSONL files")
    p_an.add_argument("inputs", nargs="+")
    p_an.add_argument("--db", default=None, help="Filter by db_id or path")
    p_an.add_argument("--format", choices=["text", "json"], default="text")
    p_an.add_argument("--out", default=None)
    p_an.add_argument("--min-wait-ms", type=float, default=None)
    p_an.add_argument("--no-os", action="store_true")
    p_an.add_argument("--strict", action="store_true")
    p_an.set_defaults(func=_cmd_analyze)

    p_db = sub.add_parser("db", help="List databases, processes, and connections")
    p_db.add_argument("inputs", nargs="+")
    p_db.set_defaults(func=_cmd_db)

    p_blk = sub.add_parser("blockers", help="Show top lock blockers")
    p_blk.add_argument("inputs", nargs="+")
    p_blk.add_argument("--top", type=int, default=20)
    p_blk.set_defaults(func=_cmd_blockers)

    p_ch = sub.add_parser("chains", help="Show blocking chains and cycles")
    p_ch.add_argument("inputs", nargs="+")
    p_ch.add_argument("--at", type=int, default=None)
    p_ch.add_argument("--dot", action="store_true")
    p_ch.set_defaults(func=_cmd_chains)

    p_tl = sub.add_parser("timeline", help="Display merged event timeline")
    p_tl.add_argument("inputs", nargs="+")
    p_tl.add_argument("--conn", default=None)
    p_tl.add_argument("--from", dest="from_ns", type=int, default=None)
    p_tl.add_argument("--to", dest="to_ns", type=int, default=None)
    p_tl.add_argument("--locks-only", action="store_true")
    p_tl.set_defaults(func=_cmd_timeline)

    p_ex = sub.add_parser("explain", help="Explain findings with facts vs inferences")
    p_ex.add_argument("inputs", nargs="+")
    p_ex.add_argument("--finding", dest="finding_id", default=None)
    p_ex.set_defaults(func=_cmd_explain)

    p_ms = sub.add_parser("missing", help="Report drops, gaps, blind windows, and model divergence")
    p_ms.add_argument("inputs", nargs="+")
    p_ms.set_defaults(func=_cmd_missing)

    p_exp = sub.add_parser("export", help="Export analysis in json, csv, or chrome-trace format")
    p_exp.add_argument("inputs", nargs="+")
    p_exp.add_argument("--format", choices=["json", "csv", "chrome-trace"], required=True)
    p_exp.add_argument("--out", default=None)
    p_exp.set_defaults(func=_cmd_export)

    p_rec = sub.add_parser("recover", help="Recover unflushed events from proc-*.ring files")
    p_rec.add_argument("target")
    p_rec.set_defaults(func=_cmd_recover)

    p_smp = sub.add_parser("sample", help="Sample /proc/locks for a SQLite database")
    p_smp.add_argument("--db", required=True)
    p_smp.add_argument("--interval", default="20ms")
    p_smp.add_argument("--duration", type=float, default=None)
    p_smp.add_argument("--max-records", type=int, default=None)
    p_smp.add_argument("--out", default=None)
    p_smp.set_defaults(func=_cmd_sample)

    p_run = sub.add_parser("run", help="Launch a command with LOCKSCOPE_* environment variables")
    p_run.add_argument("--dir", default=None)
    p_run.add_argument("--run-id", default=None)
    p_run.add_argument("cmd", nargs=argparse.REMAINDER)
    p_run.set_defaults(func=_cmd_run)

    p_ev = sub.add_parser("evaluate", help="Score analyzer output against ground_truth.jsonl")
    p_ev.add_argument("target")
    p_ev.add_argument("--ground-truth", default=None)
    p_ev.add_argument("--report", default=None)
    p_ev.add_argument("--format", choices=["text", "json"], default="text")
    p_ev.set_defaults(func=_cmd_evaluate)

    p_val = sub.add_parser("validate", help="Validate JSONL trace file(s) against schema")
    p_val.add_argument("files", nargs="+")
    p_val.set_defaults(func=_cmd_validate)

    p_ui = sub.add_parser("ui", help="Launch localhost-only browser Web UI for a trace directory")
    p_ui.add_argument("trace_dir", help="Trace directory or JSONL trace file")
    p_ui.add_argument("--port", type=int, default=8765, help="Localhost port (default: 8765)")
    p_ui.add_argument("--no-open", action="store_true", help="Do not automatically open browser")
    p_ui.set_defaults(func=_cmd_ui)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.func(args))
    except (IngestError, MergeError, RingRecoverError, FileNotFoundError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
