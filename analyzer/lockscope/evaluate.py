"""Ground-truth evaluation and accuracy scoring (EVENT_SCHEMA.md §3.6, T3-08)."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Optional

from lockscope.classify import AnalysisReport, analyze_run
from lockscope.report import report_to_dict


@dataclass(slots=True)
class RunEvaluation:
    """Evaluation scores for a single trace run against ground_truth.jsonl."""

    run_id: str
    scenario: str = ""
    expected_waits: int = 0
    matched_blockers_exact: int = 0
    matched_blockers_partial_only: int = 0
    matched_blockers_partial: int = 0
    matched_causes: int = 0
    false_blames: int = 0
    total_warning_findings: int = 0
    is_healthy_run: bool = False
    healthy_alarmed: bool = False
    confusion_matrix: dict[str, dict[str, int]] = field(default_factory=dict)
    details: list[dict[str, Any]] = field(default_factory=list)

    @property
    def blocker_exact_accuracy(self) -> float:
        return (self.matched_blockers_exact / self.expected_waits) if self.expected_waits else 1.0

    @property
    def blocker_partial_or_exact_accuracy(self) -> float:
        return (self.matched_blockers_partial / self.expected_waits) if self.expected_waits else 1.0

    @property
    def blocker_partial_accuracy(self) -> float:
        return self.blocker_partial_or_exact_accuracy

    @property
    def cause_accuracy(self) -> float:
        return (self.matched_causes / self.expected_waits) if self.expected_waits else 1.0

    @property
    def false_blame_rate(self) -> float:
        return (self.false_blames / self.total_warning_findings) if self.total_warning_findings else 0.0

    @property
    def healthy_run_alarm_rate(self) -> float:
        if not self.is_healthy_run:
            return 0.0
        return 1.0 if self.healthy_alarmed else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "scenario": self.scenario,
            "expected_waits": self.expected_waits,
            "matched_blockers_exact": self.matched_blockers_exact,
            "matched_blockers_partial_only": self.matched_blockers_partial_only,
            "matched_blockers_partial": self.matched_blockers_partial,
            "blocker_exact_accuracy": round(self.blocker_exact_accuracy, 4),
            "blocker_partial_or_exact_accuracy": round(self.blocker_partial_or_exact_accuracy, 4),
            "blocker_partial_accuracy": round(self.blocker_partial_accuracy, 4),
            "cause_accuracy": round(self.cause_accuracy, 4),
            "false_blame_rate": round(self.false_blame_rate, 4),
            "healthy_run_alarm_rate": round(self.healthy_run_alarm_rate, 4),
            "is_healthy_run": self.is_healthy_run,
            "healthy_alarmed": self.healthy_alarmed,
            "confusion_matrix": self.confusion_matrix,
            "details": self.details,
        }


def load_ground_truth(gt_path: Path | str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line in Path(gt_path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return records


def _build_label_maps(
    gt_records: list[dict[str, Any]],
    report_dict: dict[str, Any],
) -> tuple[dict[str, str], dict[str, int]]:
    """Map worker name -> conn_label and worker name -> pid from gt_worker."""
    worker_to_label: dict[str, str] = {}
    worker_to_pid: dict[str, int] = {}
    for rec in gt_records:
        if rec.get("t") == "gt_worker":
            w = str(rec["worker"])
            worker_to_label[w] = str(rec.get("conn_label", w))
            worker_to_pid[w] = int(rec.get("pid", 0))
    return worker_to_label, worker_to_pid


def _subject_matches_worker(
    subj: dict[str, Any],
    worker_name: str,
    worker_to_label: dict[str, str],
    worker_to_pid: dict[str, int],
) -> bool:
    label = worker_to_label.get(worker_name, worker_name)
    pid = worker_to_pid.get(worker_name, 0)
    if pid == 0 and worker_name.startswith("pid:"):
        try:
            pid = int(worker_name[4:])
        except ValueError:
            pid = 0
    if subj.get("kind") == "external_proc":
        return pid > 0 and int(subj.get("pid", 0)) == pid
    tag = str(subj.get("tag", ""))
    if tag and (tag == label or tag == worker_name):
        return True
    key = str(subj.get("key", ""))
    if key and (key == label or key == worker_name):
        return True
    return False


def evaluate_report(
    report_or_dict: AnalysisReport | dict[str, Any],
    gt_path: Path | str,
) -> RunEvaluation:
    """Score an AnalysisReport (or report.json dict) against a ground_truth.jsonl file."""
    rdict = report_to_dict(report_or_dict) if isinstance(report_or_dict, AnalysisReport) else report_or_dict
    gt_records = load_ground_truth(gt_path)
    worker_to_label, worker_to_pid = _build_label_maps(gt_records, rdict)

    run_id = str(rdict.get("inputs", {}).get("run_id", "unknown"))
    scenario = ""
    expect_waits: list[dict[str, Any]] = []
    expect_none = False

    for rec in gt_records:
        t = rec.get("t")
        if t == "gt_run":
            scenario = str(rec.get("scenario", ""))
        elif t == "gt_expect_wait":
            expect_waits.append(rec)
        elif t == "gt_expect_none":
            expect_none = True

    findings = list(rdict.get("findings", []))
    warning_findings = [f for f in findings if f.get("severity") in ("warning", "critical")]

    ev = RunEvaluation(
        run_id=run_id,
        scenario=scenario,
        expected_waits=len(expect_waits),
        total_warning_findings=len(warning_findings),
        is_healthy_run=expect_none and len(expect_waits) == 0,
        healthy_alarmed=(expect_none and len(expect_waits) == 0 and len(warning_findings) > 0),
    )

    matched_finding_ids: set[str] = set()

    for exp in expect_waits:
        victim = str(exp["victim"])
        expected_blockers = [str(b) for b in exp.get("blockers", [])]
        expected_cause = str(exp["cause"])

        # Find all findings whose victims include this victim
        cand_findings = [
            f
            for f in findings
            if any(
                _subject_matches_worker(v, victim, worker_to_label, worker_to_pid)
                for v in f.get("subjects", {}).get("victims", [])
            )
            and f.get("classification") != "transient_contention"
        ]

        predicted_causes = [str(f.get("classification", "none")) for f in cand_findings]
        primary_cause = predicted_causes[0] if predicted_causes else "none"
        ev.confusion_matrix.setdefault(expected_cause, {})
        ev.confusion_matrix[expected_cause][primary_cause] = (
            ev.confusion_matrix[expected_cause].get(primary_cause, 0) + 1
        )

        cause_hit = expected_cause in predicted_causes
        if cause_hit:
            ev.matched_causes += 1

        # Collect predicted blockers across matching findings
        matched_expected: set[str] = set()
        spurious_blocker = False
        for f in cand_findings:
            matched_finding_ids.add(str(f.get("id", "")))
            subjs = f.get("subjects", {})
            blks = subjs.get("blockers")
            if not isinstance(blks, list) or not blks:
                single = subjs.get("blocker")
                blks = [single] if isinstance(single, dict) else []
            for blk in blks:
                if not isinstance(blk, dict):
                    continue
                hit_any = False
                for eb in expected_blockers:
                    if _subject_matches_worker(blk, eb, worker_to_label, worker_to_pid):
                        matched_expected.add(eb)
                        hit_any = True
                if not hit_any:
                    spurious_blocker = True

        exact_hit = len(matched_expected) == len(expected_blockers) and not spurious_blocker and len(expected_blockers) > 0
        partial_hit = len(matched_expected) > 0
        partial_only_hit = partial_hit and not exact_hit
        if exact_hit:
            ev.matched_blockers_exact += 1
        if partial_only_hit:
            ev.matched_blockers_partial_only += 1
        if partial_hit:
            ev.matched_blockers_partial += 1

        ev.details.append({
            "victim": victim,
            "expected_blockers": expected_blockers,
            "expected_cause": expected_cause,
            "predicted_causes": predicted_causes,
            "blocker_exact": exact_hit,
            "blocker_partial_only": partial_only_hit,
            "blocker_partial": partial_hit,
            "cause_match": cause_hit,
        })

    # Count false blames among warning/critical findings
    for f in warning_findings:
        fid = str(f.get("id", ""))
        if ev.is_healthy_run:
            ev.false_blames += 1
            continue
        if fid not in matched_finding_ids:
            ev.false_blames += 1
            continue
        # Also check if blocker matches any expected blocker
        blk = f.get("subjects", {}).get("blocker")
        if isinstance(blk, dict):
            all_exp_blockers = {str(b) for exp in expect_waits for b in exp.get("blockers", [])}
            if all_exp_blockers and not any(
                _subject_matches_worker(blk, eb, worker_to_label, worker_to_pid) for eb in all_exp_blockers
            ):
                ev.false_blames += 1

    return ev


def evaluate_run_dir(
    run_dir: Path | str,
    *,
    gt_path: Optional[Path | str] = None,
    report_path: Optional[Path | str] = None,
) -> RunEvaluation:
    """Evaluate a run directory using report.json if provided or by running analyze_run."""
    rdir = Path(run_dir)
    gt = Path(gt_path) if gt_path is not None else (rdir / "ground_truth.jsonl")
    if report_path is not None:
        rdict = json.loads(Path(report_path).read_text(encoding="utf-8"))
        return evaluate_report(rdict, gt)
    report = analyze_run(rdir)
    return evaluate_report(report, gt)


def evaluate_suite(root_dir: Path | str) -> dict[str, Any]:
    """Evaluate all subdirectories under root_dir containing ground_truth.jsonl."""
    root = Path(root_dir)
    runs: list[RunEvaluation] = []
    for gt_file in sorted(root.rglob("ground_truth.jsonl")):
        rdir = gt_file.parent
        rep_file = rdir / "report.json"
        runs.append(
            evaluate_run_dir(
                rdir,
                gt_path=gt_file,
                report_path=rep_file if rep_file.exists() else None,
            )
        )

    total_exp = sum(r.expected_waits for r in runs)
    total_exact = sum(r.matched_blockers_exact for r in runs)
    total_partial_only = sum(r.matched_blockers_partial_only for r in runs)
    total_partial = sum(r.matched_blockers_partial for r in runs)
    total_cause = sum(r.matched_causes for r in runs)
    total_false = sum(r.false_blames for r in runs)
    total_warn = sum(r.total_warning_findings for r in runs)
    healthy_runs = [r for r in runs if r.is_healthy_run]
    healthy_alarms = sum(1 for r in healthy_runs if r.healthy_alarmed)

    cm: dict[str, dict[str, int]] = {}
    for r in runs:
        for exp_c, preds in r.confusion_matrix.items():
            row = cm.setdefault(exp_c, {})
            for pred_c, cnt in preds.items():
                row[pred_c] = row.get(pred_c, 0) + cnt

    return {
        "runs_evaluated": len(runs),
        "expected_waits": total_exp,
        "matched_blockers_exact": total_exact,
        "matched_blockers_partial_only": total_partial_only,
        "matched_blockers_partial": total_partial,
        "blocker_exact_accuracy": round((total_exact / total_exp) if total_exp else 1.0, 4),
        "blocker_partial_or_exact_accuracy": round((total_partial / total_exp) if total_exp else 1.0, 4),
        "blocker_partial_accuracy": round((total_partial / total_exp) if total_exp else 1.0, 4),
        "cause_accuracy": round((total_cause / total_exp) if total_exp else 1.0, 4),
        "false_blame_rate": round((total_false / total_warn) if total_warn else 0.0, 4),
        "healthy_run_alarm_rate": round((healthy_alarms / len(healthy_runs)) if healthy_runs else 0.0, 4),
        "confusion_matrix": cm,
        "runs": [r.to_dict() for r in runs],
    }
