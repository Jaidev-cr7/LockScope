"""Multi-process deterministic k-way merge and interval certainty helpers (T2-05)."""

from __future__ import annotations

from dataclasses import dataclass, field
import heapq
from typing import Optional

from lockscope.config import AnalyzerConfig
from lockscope.ingest import TraceBundle
from lockscope.model import BlindWindow, Certainty, Event, Interval

_CERTAINTY_RANK: dict[Certainty, int] = {
    "unattributed": 0,
    "possible": 1,
    "probable": 2,
    "exact": 3,
}


class MergeError(Exception):
    """Raised when trace streams cannot be safely merged (e.g. mixed boot_id)."""


@dataclass(slots=True)
class MergedTrace:
    """Deterministically merged event timeline with associated registries."""

    events: list[Event]
    trace: TraceBundle
    warnings: list[str] = field(default_factory=list)


def cap_certainty(certainty: Certainty, cap: Certainty) -> Certainty:
    """Return the lower of two certainty levels."""
    if _CERTAINTY_RANK[certainty] <= _CERTAINTY_RANK[cap]:
        return certainty
    return cap


def has_ordering_overlap(a: Interval, b: Interval) -> bool:
    """True if two call brackets overlap in monotonic time."""
    return a.possibly_overlaps(b)


def in_blind_window(
    iv: Interval,
    blind_windows: list[BlindWindow],
    proc_id: Optional[str] = None,
) -> bool:
    """True if interval iv overlaps any blind window (optionally scoped to proc_id)."""
    for bw in blind_windows:
        if proc_id is not None and bw.proc_id != proc_id:
            continue
        bw_iv = Interval(bw.start_ns, bw.end_ns)
        if iv.possibly_overlaps(bw_iv):
            return True
    return False


def interval_certainty(
    attempt: Interval,
    hold_since: Interval,
    hold_end: Optional[Interval] = None,
) -> Optional[Certainty]:
    """Evaluate interval overlap certainty between a failed attempt and a hold.

    Per ARCHITECTURE.md §10.2:
    - Hold acquired in [hold_since.start_ns, hold_since.end_ns]:
      possible from start_ns, certain from end_ns.
    - Hold released in [hold_end.start_ns, hold_end.end_ns] (if released):
      certain until start_ns, possible until end_ns.
    Returns None if the hold is definitely before or definitely after the attempt.
    """
    if hold_since.start_ns > attempt.end_ns:
        return None
    if hold_end is not None and hold_end.end_ns < attempt.start_ns:
        return None

    certain_start = hold_since.end_ns
    certain_end = hold_end.start_ns if hold_end is not None else None

    # Attempt entirely within the certain hold window -> exact
    if certain_start <= attempt.start_ns and (certain_end is None or attempt.end_ns <= certain_end):
        return "exact"

    # Attempt overlaps the certain hold window (valid non-empty certain window) -> probable
    if certain_end is None or certain_start <= certain_end:
        if certain_start <= attempt.end_ns and (certain_end is None or certain_end >= attempt.start_ns):
            return "probable"

    # Only the boundary [ts, te] intervals overlap -> possible
    return "possible"


def merge_traces(
    trace: TraceBundle,
    config: Optional[AnalyzerConfig] = None,
) -> MergedTrace:
    """Validate cross-process merge preconditions and perform deterministic k-way merge.

    Merge key: (ev.t_eff, proc_idx, ev.seq) where proc_idx is sorted by proc_id.
    """
    cfg = config or AnalyzerConfig()
    warnings: list[str] = []

    # 1. Verify shared boot_id across all instrumented processes
    boot_ids: set[str] = set()
    offsets_ns: list[tuple[str, int]] = []
    for proc_id in sorted(trace.processes):
        pinfo = trace.processes[proc_id]
        if pinfo.boot_id:
            boot_ids.add(pinfo.boot_id)
        if pinfo.real_ns and pinfo.mono_ns:
            offsets_ns.append((proc_id, pinfo.real_ns - pinfo.mono_ns))

    if len(boot_ids) > 1:
        raise MergeError(
            f"cannot merge traces from different boots: {sorted(boot_ids)}"
        )

    # Also check OS snapshots boot_id if instrumented boot_id is known
    if boot_ids:
        primary_boot = next(iter(boot_ids))
        for os_ev in trace.os_events:
            os_boot = os_ev.raw.get("boot_id")
            if os_boot and os_boot != primary_boot:
                raise MergeError(
                    f"OS event boot_id '{os_boot}' does not match process boot_id '{primary_boot}'"
                )

    # 2. Check (real_ns - mono_ns) clock skew across proc_starts
    if len(offsets_ns) > 1:
        vals = [off for _, off in offsets_ns]
        skew_ns = max(vals) - min(vals)
        tol_ns = int(cfg.clock_skew_tol_ms * 1_000_000)
        if skew_ns > tol_ns:
            msg = (
                f"time_namespace_or_clock_drift: clock offset skew between proc_starts is "
                f"{skew_ns / 1_000_000:.2f}ms (exceeds tolerance {cfg.clock_skew_tol_ms:.1f}ms; possible time namespace)"
            )
            warnings.append(msg)
            trace.integrity.warnings.append(msg)

    # 2b. Check PID namespace mismatch across instrumented processes
    pidns_vals = sorted({
        pinfo.pidns
        for pinfo in trace.processes.values()
        if pinfo.instrumented and pinfo.pidns
    })
    if len(pidns_vals) > 1:
        msg = (
            f"pid_namespace_mismatch: instrumented processes span multiple PID namespaces "
            f"({', '.join(pidns_vals)}); /proc/locks PID correlation may be degraded"
        )
        warnings.append(msg)
        trace.integrity.warnings.append(msg)

    # 3. Deterministic k-way heap merge ordered by (t_eff, proc_idx, seq)
    sorted_proc_ids = sorted(trace.proc_streams.keys())
    streams: list[list[Event]] = []
    for proc_id in sorted_proc_ids:
        # Each per-process stream may have multiple threads; sort by (t_eff, seq)
        stream = sorted(trace.proc_streams[proc_id], key=lambda e: (e.t_eff, e.seq))
        streams.append(stream)

    # Group OS events by src so each source is a sorted stream after instrumented processes
    os_by_src: dict[str, list[Event]] = {}
    for ev in trace.os_events:
        os_by_src.setdefault(ev.src or "os", []).append(ev)
    for src in sorted(os_by_src):
        stream = sorted(os_by_src[src], key=lambda e: (e.t_eff, e.seq))
        streams.append(stream)

    heap: list[tuple[int, int, int, int, Event]] = []
    for proc_idx, stream in enumerate(streams):
        if stream:
            ev = stream[0]
            heapq.heappush(heap, (ev.t_eff, proc_idx, ev.seq, 0, ev))

    merged: list[Event] = []
    while heap:
        _, proc_idx, _, elem_idx, ev = heapq.heappop(heap)
        merged.append(ev)
        next_idx = elem_idx + 1
        stream = streams[proc_idx]
        if next_idx < len(stream):
            nxt = stream[next_idx]
            heapq.heappush(heap, (nxt.t_eff, proc_idx, nxt.seq, next_idx, nxt))

    return MergedTrace(events=merged, trace=trace, warnings=warnings)
