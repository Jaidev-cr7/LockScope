"""Report serialization (lockscope.report/1), text formatters, and exporters (T3-06)."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import json
from typing import Any, Optional

from lockscope import __version__
from lockscope.classify import AnalysisReport
from lockscope.graph import export_dot, node_key_str
from lockscope.model import ConnKey, OsHolder, REPORT_SCHEMA
from lockscope.oslocks import get_os_lock_capability


def _serialize_holder(holder: ConnKey | OsHolder, report: AnalysisReport) -> dict[str, Any]:
    if isinstance(holder, OsHolder):
        return {
            "kind": "external_proc",
            "pid": holder.pid,
            "comm": holder.comm,
            "cmdline": holder.cmdline,
            "decoded_lock": holder.decoded_lock,
            "key": f"os:{holder.pid}",
        }
    pinfo = report.trace.processes.get(holder[0])
    return {
        "kind": "conn",
        "proc_id": holder[0],
        "conn_no": holder[1],
        "pid": pinfo.pid if pinfo else 0,
        "tag": report.trace.conn_tags.get(holder, ""),
        "key": node_key_str(holder),
    }


def build_observability_summary(report: AnalysisReport) -> dict[str, Any]:
    """Build structured degraded-observability and integrity summary for report.json & UI."""
    trace = report.trace
    integrity = trace.integrity
    ambiguous_conns = [
        {
            "proc_id": proc_id,
            "file_no": file_no,
            "db_id": trace.file_db.get((proc_id, file_no), ""),
            "candidate_conns": sorted(conns),
        }
        for (proc_id, file_no), conns in sorted(trace.ambiguous_files.items())
    ]
    return {
        "dropped_events": integrity.dropped,
        "blind_windows": [
            {
                "proc_id": bw.proc_id,
                "start_ns": bw.start_ns,
                "end_ns": bw.end_ns,
                "missing_seqs": bw.missing_seqs,
                "reason": bw.reason,
            }
            for bw in integrity.blind_windows
        ],
        "model_divergence": integrity.model_divergence,
        "ordering_overlaps": integrity.ordering_overlaps,
        "ambiguous_connections": ambiguous_conns,
        "ambiguous_event_count": len(trace.ambiguous_events),
        "wal_exclusive_no_shm": sorted(trace.wal_exclusive_no_shm_dbs),
        "trace_v2_replaced": bool(trace.trace_v2_replaced_events),
        "trace_v2_replaced_events": list(trace.trace_v2_replaced_events),
        "ns_mismatch": any("pid_namespace_mismatch" in w for w in integrity.warnings),
        "time_ns_drift": any("time_namespace_or_clock_drift" in w for w in integrity.warnings),
        "os_lock_capability": get_os_lock_capability(),
        "warnings": list(integrity.warnings),
    }


def report_to_dict(report: AnalysisReport) -> dict[str, Any]:
    """Convert AnalysisReport to a dict conforming to schema/lockscope-report.schema.json."""
    trace = report.trace
    integrity = trace.integrity

    processes_out = [
        {
            "proc_id": p.proc_id,
            "pid": p.pid,
            "start_ticks": p.start_ticks,
            "exe": p.exe,
            "instrumented": p.instrumented,
            "ended": p.ended,
            "events_emitted": p.events_emitted,
            "events_dropped": p.events_dropped,
        }
        for _, p in sorted(trace.processes.items())
    ]

    databases_out = [
        {
            "db_id": d.db_id,
            "dev_ino": d.db_id,
            "path": d.path,
            "journal_mode": d.journal_mode,
        }
        for _, d in sorted(trace.dbs.items())
    ]

    waits_out = []
    for w in report.replay.waits:
        pinfo = trace.processes.get(w.waiter[0])
        waits_out.append({
            "id": w.id,
            "waiter": {
                "proc_id": w.waiter[0],
                "conn_no": w.waiter[1],
                "pid": pinfo.pid if pinfo else 0,
                "tag": trace.conn_tags.get(w.waiter, ""),
                "key": node_key_str(w.waiter),
            },
            "db_id": w.db_id,
            "resource": w.resource,
            "level_req": w.level_req,
            "first_fail_ns": w.first_fail.start_ns,
            "end_ns": w.end.end_ns if w.end else w.first_fail.end_ns,
            "duration_ms": round(w.duration_ms, 3),
            "outcome": w.outcome,
            "intent": w.intent,
            "unexplained": w.unexplained,
            "attempts": list(w.attempts),
            "sleeps": list(w.sleeps),
            "limits": list(w.limits),
            "blockers": [
                {
                    "holder": _serialize_holder(b.holder, report),
                    "level": b.holder_level,
                    "overlap_ms": round(b.overlap.duration_ms, 3),
                    "certainty": b.certainty,
                    "evidence": list(b.evidence),
                    "limits": list(b.limits),
                }
                for b in w.blockers
            ],
        })

    edges_out = [
        {
            "waiter": node_key_str(e.waiter),
            "holder": node_key_str(e.holder),
            "db_id": e.db_id,
            "kind": e.kind,
            "resource": e.resource,
            "start_ns": e.interval.start_ns,
            "end_ns": e.interval.end_ns,
            "certainty": e.certainty,
            "evidence": list(e.evidence),
        }
        for e in report.graph.edges
    ]

    chains_out = [
        {
            "at_ns": c.at_ns,
            "db_id": c.db_id,
            "root": node_key_str(c.root),
            "path": [node_key_str(n) for n in c.path],
            "certainty": c.certainty,
        }
        for c in report.graph.chains
    ]

    cycles_out = [
        {
            "nodes": [node_key_str(n) for n in cyc.nodes],
            "at_ns": cyc.at_ns,
            "db_id": cyc.db_id,
            "verdict": cyc.verdict,
            "evidence": list(cyc.evidence),
        }
        for cyc in report.graph.cycles
    ]

    findings_out = [
        {
            "id": f.id,
            "classification": f.classification,
            "severity": f.severity,
            "confidence": {
                "level": f.confidence.level,
                "score": f.confidence.score,
                "factors": list(f.confidence.factors),
            },
            "subjects": f.subjects,
            "sql": f.sql,
            "wait_ms": f.wait_ms,
            "facts": [{"text": fact.text, "events": list(fact.events)} for fact in f.facts],
            "inferences": [
                {"claim": inf.claim, "rule": inf.rule, "basis": list(inf.basis)}
                for inf in f.inferences
            ],
            "explanation": f.explanation,
            "remediation": list(f.remediation),
            "limits": list(f.limits),
        }
        for f in report.findings
    ]

    non_probe_waits = [w for w in report.replay.waits if w.intent != "probe"]
    max_wait_ms = round(max((w.duration_ms for w in non_probe_waits), default=0.0), 3)

    return {
        "schema": REPORT_SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "lockscope_version": __version__,
        "inputs": {
            "run_id": report.run_id,
            "processes": processes_out,
        },
        "databases": databases_out,
        "integrity": {
            "events": integrity.events,
            "dropped": integrity.dropped,
            "gaps": list(integrity.gaps),
            "blind_windows": [
                {
                    "proc_id": bw.proc_id,
                    "start_ns": bw.start_ns,
                    "end_ns": bw.end_ns,
                    "missing_seqs": bw.missing_seqs,
                    "reason": bw.reason,
                }
                for bw in integrity.blind_windows
            ],
            "model_divergence": integrity.model_divergence,
            "ordering_overlaps": integrity.ordering_overlaps,
            "warnings": list(integrity.warnings),
            "observability": build_observability_summary(report),
        },
        "waits": waits_out,
        "edges": edges_out,
        "chains": chains_out,
        "cycles": cycles_out,
        "findings": findings_out,
        "os_evidence": list(report.os_evidence),
        "summary": {
            "waits": len(non_probe_waits),
            "max_wait_ms": max_wait_ms,
            "root_blockers": [node_key_str(r) for r in report.graph.root_blockers],
            "findings_warning_or_critical": sum(
                1 for f in report.findings if f.severity in ("warning", "critical")
            ),
        },
    }


def report_to_json(report: AnalysisReport, *, indent: int = 2) -> str:
    return json.dumps(report_to_dict(report), indent=indent) + "\n"


def format_analyze_text(report: AnalysisReport) -> str:
    """Human-readable summary for `lockscope analyze`."""
    d = report_to_dict(report)
    s = d["summary"]
    integ = d["integrity"]
    lines = [
        f"LockScope Analysis — run={report.run_id}",
        f"Processes: {len(d['inputs']['processes'])} | Databases: {len(d['databases'])} | Events: {integ['events']}",
        f"Waits: {s['waits']} | Max wait: {s['max_wait_ms']:.2f} ms | Root blockers: {', '.join(s['root_blockers']) or 'none'}",
    ]
    if integ["dropped"] or integ["model_divergence"] or integ["blind_windows"]:
        lines.append(
            f"Integrity: dropped={integ['dropped']}, blind_windows={len(integ['blind_windows'])}, "
            f"model_divergence={integ['model_divergence']}, ordering_overlaps={integ['ordering_overlaps']}"
        )
    lines.append("")
    if not report.findings:
        lines.append("Findings: none (healthy workload)")
    else:
        lines.append(f"Findings ({len(report.findings)}):")
        for f in report.findings:
            blk = f.subjects.get("blocker", {})
            blk_lbl = blk.get("tag") or blk.get("key") or "unknown"
            lines.append(
                f"  [{f.severity.upper()}] {f.id} {f.classification} "
                f"(confidence={f.confidence.level}/{f.confidence.score:.2f}, wait={f.wait_ms:.1f}ms, blocker={blk_lbl})"
            )
            lines.append(f"    {f.explanation}")
    return "\n".join(lines) + "\n"


def format_db_text(report: AnalysisReport) -> str:
    lines = [f"Databases ({len(report.trace.dbs)}):"]
    for db_id, info in sorted(report.trace.dbs.items()):
        lines.append(f"  {db_id}  mode={info.journal_mode}  path={info.path}")
    lines.append(f"Processes ({len(report.trace.processes)}):")
    for proc_id, p in sorted(report.trace.processes.items()):
        lines.append(
            f"  {proc_id}  pid={p.pid}  ended={p.ended}  events={p.events_emitted}  dropped={p.events_dropped}  exe={p.exe}"
        )
    if report.trace.conn_tags:
        lines.append("Connections (tagged):")
        for conn, tag in sorted(report.trace.conn_tags.items()):
            lines.append(f"  {node_key_str(conn)}  tag={tag}")
    return "\n".join(lines) + "\n"


def format_blockers_text(report: AnalysisReport, *, top: int = 20) -> str:
    agg: dict[str, dict[str, Any]] = {}
    for w in report.replay.waits:
        if w.intent == "probe":
            continue
        for b in w.blockers:
            key = node_key_str(b.holder)
            entry = agg.setdefault(
                key,
                {"key": key, "count": 0, "total_ms": 0.0, "max_ms": 0.0, "certainty": b.certainty, "victims": set()},
            )
            entry["count"] += 1
            entry["total_ms"] += w.duration_ms
            entry["max_ms"] = max(entry["max_ms"], w.duration_ms)
            entry["victims"].add(node_key_str(w.waiter))

    rows = sorted(agg.values(), key=lambda r: (-r["total_ms"], -r["max_ms"], r["key"]))[:top]
    if not rows:
        return "No blockers observed.\n"
    lines = ["Top Blockers:"]
    for r in rows:
        lines.append(
            f"  {r['key']}  waits={r['count']}  total={r['total_ms']:.1f}ms  "
            f"max={r['max_ms']:.1f}ms  certainty={r['certainty']}  victims={','.join(sorted(r['victims']))}"
        )
    return "\n".join(lines) + "\n"


def format_chains_text(report: AnalysisReport, *, at_ns: Optional[int] = None, dot: bool = False) -> str:
    if dot:
        return export_dot(report.graph, conn_tags=report.trace.conn_tags)
    chains = report.graph.chains
    if at_ns is not None:
        chains = [c for c in chains if c.at_ns == at_ns]
    lines = [f"Blocking Chains ({len(chains)}):"]
    for c in chains:
        path_str = " -> ".join(node_key_str(n) for n in c.path)
        lines.append(f"  t={c.at_ns}  root={node_key_str(c.root)}  [{c.certainty}]  {path_str}")
    if report.graph.cycles:
        lines.append(f"Cycles ({len(report.graph.cycles)}):")
        for cyc in report.graph.cycles:
            lines.append(
                f"  t={cyc.at_ns}  verdict={cyc.verdict}  nodes={' <-> '.join(node_key_str(n) for n in cyc.nodes)}"
            )
    return "\n".join(lines) + "\n"


def format_timeline_text(
    report: AnalysisReport,
    *,
    conn_filter: Optional[str] = None,
    from_ns: Optional[int] = None,
    to_ns: Optional[int] = None,
    locks_only: bool = False,
) -> str:
    lock_types = frozenset({"lock", "unlock", "shm_lock", "chkres", "sleep", "file_close", "app_error"})
    lines: list[str] = []
    for ev in report.merged.events:
        if locks_only and ev.t not in lock_types:
            continue
        if from_ns is not None and ev.te < from_ns:
            continue
        if to_ns is not None and ev.ts > to_ns:
            continue
        c_no = int(ev.raw.get("conn_no", 0))
        ckey = f"{ev.p}#{c_no}" if ev.p and c_no else ev.p or ev.src
        if conn_filter and conn_filter not in ckey:
            continue
        detail = ""
        if ev.t == "lock":
            detail = f"{ev.raw.get('lvl_req')} rc={ev.raw.get('rc')} ok={ev.raw.get('ok')}"
        elif ev.t == "unlock":
            detail = f"-> {ev.raw.get('lvl_to')}"
        elif ev.t == "shm_lock":
            detail = f"off={ev.raw.get('off')} n={ev.raw.get('n')} {ev.raw.get('fl')} ok={ev.raw.get('ok')}"
        elif ev.t == "sleep":
            detail = f"{ev.raw.get('us')}us"
        lines.append(f"{ev.ts}  {ev.ref:<20}  {ckey:<18}  {ev.t:<14}  {detail}")
    return "\n".join(lines) + ("\n" if lines else "No matching events.\n")


def format_explain_text(report: AnalysisReport, *, finding_id: Optional[str] = None) -> str:
    selected = report.findings
    if finding_id:
        selected = [f for f in selected if f.id.lower() == finding_id.lower()]
    if not selected:
        return "No matching findings.\n"
    lines: list[str] = []
    for f in selected:
        lines.append(f"=== {f.id}: {f.classification} [{f.severity.upper()}] ===")
        lines.append(f"Confidence: {f.confidence.level} ({f.confidence.score:.2f}) factors={f.confidence.factors}")
        lines.append(f"Wait: {f.wait_ms:.2f} ms")
        if f.sql:
            lines.append(f"SQL ({f.sql.get('ctx_level', 'N')}): {f.sql.get('text', '')}")
        lines.append("Facts (observed):")
        for idx, fact in enumerate(f.facts, 1):
            ev_str = f" [{', '.join(fact.events)}]" if fact.events else ""
            lines.append(f"  f:{idx} {fact.text}{ev_str}")
        if f.inferences:
            lines.append("Inferences:")
            for inf in f.inferences:
                lines.append(f"  [{inf.rule}] {inf.claim} (basis={', '.join(inf.basis)})")
        if f.remediation:
            lines.append("Remediation:")
            for rem in f.remediation:
                lines.append(f"  - {rem}")
        if f.limits:
            lines.append(f"Uncertainty limits: {', '.join(f.limits)}")
        lines.append("")
    return "\n".join(lines)


def format_missing_text(report: AnalysisReport) -> str:
    integ = report.trace.integrity
    lines = [
        f"Integrity Summary — events={integ.events}, dropped={integ.dropped}, "
        f"model_divergence={integ.model_divergence}, ordering_overlaps={integ.ordering_overlaps}",
        f"Gaps: {len(integ.gaps)}",
    ]
    for g in integ.gaps:
        lines.append(
            f"  proc={g['proc_id']} seq {g['after_seq']}..{g['before_seq']} "
            f"(missing {g['missing_seqs']}, {g['start_ns']}..{g['end_ns']})"
        )
    lines.append(f"Blind Windows: {len(integ.blind_windows)}")
    for bw in integ.blind_windows:
        lines.append(
            f"  proc={bw.proc_id} reason={bw.reason} missing={bw.missing_seqs} "
            f"[{bw.start_ns}, {bw.end_ns}]"
        )
    crashed = [p for p in report.trace.processes.values() if p.ended != "clean"]
    if crashed:
        lines.append(f"Non-clean Processes ({len(crashed)}):")
        for p in crashed:
            lines.append(f"  {p.proc_id} pid={p.pid} ended={p.ended}")
    obs = build_observability_summary(report)
    if obs["ambiguous_connections"]:
        lines.append(f"Ambiguous Shared-Cache Connections ({len(obs['ambiguous_connections'])}):")
        for item in obs["ambiguous_connections"]:
            lines.append(
                f"  proc={item['proc_id']} file_no={item['file_no']} db={item['db_id'] or 'unknown'} "
                f"candidates={item['candidate_conns']}"
            )
    if obs["wal_exclusive_no_shm"]:
        lines.append(f"WAL Exclusive Locking Mode (no -shm): {', '.join(obs['wal_exclusive_no_shm'])}")
    if obs["trace_v2_replaced"]:
        lines.append(
            f"SQLite trace_v2 Replaced Suspected: {len(obs['trace_v2_replaced_events'])} notice(s) "
            f"({', '.join(obs['trace_v2_replaced_events'])})"
        )
    if obs["ns_mismatch"]:
        lines.append("PID Namespace Mismatch: detected (/proc/locks PID correlation degraded)")
    if obs["time_ns_drift"]:
        lines.append("Time Namespace / Clock Drift: detected (cross-process ordering tolerance exceeded)")
    os_cap = obs["os_lock_capability"]
    lines.append(f"OS Lock Capability: platform={os_cap['platform']} granularity={os_cap['granularity']}")
    for lim in os_cap.get("limits", []):
        lines.append(f"  limit: {lim}")
    if integ.warnings:
        lines.append("Warnings:")
        for w in integ.warnings:
            lines.append(f"  - {w}")
    return "\n".join(lines) + "\n"


def export_csv(report: AnalysisReport) -> str:
    """Export waits and primary blockers as CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "wait_id", "db_id", "waiter", "resource", "level_req",
        "first_fail_ns", "end_ns", "duration_ms", "outcome", "intent",
        "blocker", "blocker_level", "certainty", "unexplained",
    ])
    for w in report.replay.waits:
        end_ns = w.end.end_ns if w.end else w.first_fail.end_ns
        if w.blockers:
            for b in w.blockers:
                writer.writerow([
                    w.id, w.db_id, node_key_str(w.waiter), w.resource, w.level_req,
                    w.first_fail.start_ns, end_ns, f"{w.duration_ms:.3f}", w.outcome, w.intent,
                    node_key_str(b.holder), b.holder_level, b.certainty, w.unexplained,
                ])
        else:
            writer.writerow([
                w.id, w.db_id, node_key_str(w.waiter), w.resource, w.level_req,
                w.first_fail.start_ns, end_ns, f"{w.duration_ms:.3f}", w.outcome, w.intent,
                "", "", "", w.unexplained,
            ])
    return buf.getvalue()


def export_chrome_trace(report: AnalysisReport) -> str:
    """Export timeline and waits in Chrome Trace Event Format (JSON)."""
    trace_events: list[dict[str, Any]] = []
    t0 = report.merged.events[0].ts if report.merged.events else 0

    for ev in report.merged.events:
        if ev.t not in ("lock", "unlock", "shm_lock", "sleep", "sync", "stmt_start", "stmt_end", "app_error"):
            continue
        pinfo = report.trace.processes.get(ev.p)
        pid = pinfo.pid if pinfo else 0
        tid = ev.tid or int(ev.raw.get("conn_no", 0))
        ts_us = (ev.ts - t0) / 1000.0
        dur_us = max(0.0, (ev.te - ev.ts) / 1000.0)
        if ev.t == "sleep":
            dur_us = float(ev.raw.get("us", 0))
        if dur_us > 0:
            trace_events.append({
                "name": ev.t,
                "cat": "lockscope",
                "ph": "X",
                "ts": round(ts_us, 3),
                "dur": round(dur_us, 3),
                "pid": pid,
                "tid": tid,
                "args": {"ref": ev.ref, "rc": ev.raw.get("rc", 0)},
            })
        else:
            trace_events.append({
                "name": ev.t,
                "cat": "lockscope",
                "ph": "i",
                "s": "t",
                "ts": round(ts_us, 3),
                "pid": pid,
                "tid": tid,
                "args": {"ref": ev.ref},
            })

    for w in report.replay.waits:
        pinfo = report.trace.processes.get(w.waiter[0])
        pid = pinfo.pid if pinfo else 0
        end_ns = w.end.end_ns if w.end else w.first_fail.end_ns
        trace_events.append({
            "name": f"WAIT:{w.resource}:{w.level_req}",
            "cat": "wait",
            "ph": "X",
            "ts": round((w.first_fail.start_ns - t0) / 1000.0, 3),
            "dur": round(max(0.0, (end_ns - w.first_fail.start_ns) / 1000.0), 3),
            "pid": pid,
            "tid": w.waiter[1],
            "args": {"wait_id": w.id, "outcome": w.outcome, "blockers": [node_key_str(b.holder) for b in w.blockers]},
        })

    return json.dumps({"traceEvents": trace_events}, indent=2) + "\n"
