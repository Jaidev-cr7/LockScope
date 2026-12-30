"""Evidence-based root-cause classification and analysis pipeline (ARCHITECTURE.md §13, T3-05)."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Generic, Iterable, Literal, Optional, TypeVar

from lockscope.config import AnalyzerConfig
from lockscope.graph import BlockingGraph, InvalidationEvent, build_blocking_graph, node_key_str
from lockscope.ingest import TraceBundle, ingest_traces
from lockscope.merge import MergedTrace, merge_traces
from lockscope.model import (
    BlockerObs,
    Certainty,
    Confidence,
    ConnKey,
    EvRef,
    Fact,
    Finding,
    Inference,
    Interval,
    OsHolder,
    Wait,
    WalSlot,
)
from lockscope.oslocks import is_blocker_lock
from lockscope.waits import ReplayResult, replay_and_reconstruct_waits

_WRITE_HOLD_LEVELS = frozenset({
    "RESERVED",
    "PENDING",
    "EXCLUSIVE",
    "WRITE:EXCLUSIVE",
    "WAL_WRITE",
})


@dataclass(slots=True)
class AnalysisReport:
    """Complete in-memory output of `analyze_run`."""

    run_id: str
    trace: TraceBundle
    merged: MergedTrace
    replay: ReplayResult
    graph: BlockingGraph
    findings: list[Finding] = field(default_factory=list)
    os_evidence: list[dict[str, Any]] = field(default_factory=list)
    config: AnalyzerConfig = field(default_factory=AnalyzerConfig)


@dataclass(slots=True)
class _StmtSpan:
    stmt_no: int
    sql_id: str
    start_ns: int
    end_ns: Optional[int]
    start_ref: EvRef
    end_ref: Optional[EvRef] = None


_INF_NS = 1 << 62
_T = TypeVar("_T")


class _IntervalIndex(Generic[_T]):
    """Pure-Python 2-level block-indexed interval structure for O(log N + K) overlap queries.

    Stores intervals sorted by start_ns with max(end_ns) summaries per 64-item block
    and per 4096-item superblock so long-lived/unclosed intervals never cause O(N) scans.
    """

    __slots__ = ("starts", "ends", "items", "b_max", "sb_max")

    def __init__(
        self,
        starts: list[int],
        ends: list[int],
        items: list[_T],
        b_max: list[int],
        sb_max: list[int],
    ) -> None:
        self.starts = starts
        self.ends = ends
        self.items = items
        self.b_max = b_max
        self.sb_max = sb_max

    @classmethod
    def empty(cls) -> "_IntervalIndex[Any]":
        return cls([], [], [], [], [])

    @classmethod
    def build(cls, entries: list[tuple[int, int, _T]]) -> "_IntervalIndex[_T]":
        if not entries:
            return cls([], [], [], [], [])
        entries.sort(key=lambda x: x[0])
        starts = [e[0] for e in entries]
        ends = [e[1] for e in entries]
        items = [e[2] for e in entries]
        n = len(ends)
        b_max = [max(ends[i : i + 64]) for i in range(0, n, 64)]
        nb = len(b_max)
        sb_max = [max(b_max[i : i + 64]) for i in range(0, nb, 64)]
        return cls(starts, ends, items, b_max, sb_max)

    def query(self, q_start: int, q_end: int) -> list[_T]:
        starts = self.starts
        if not starts:
            return []
        hi = bisect_right(starts, q_end)
        if hi == 0:
            return []
        ends = self.ends
        items = self.items
        b_max = self.b_max
        sb_max = self.sb_max
        out: list[_T] = []
        last_b = (hi - 1) >> 6
        last_sb = last_b >> 6
        for sb in range(last_sb + 1):
            if sb_max[sb] < q_start:
                continue
            b_lo = sb << 6
            b_hi = b_lo + 64
            if b_hi > last_b + 1:
                b_hi = last_b + 1
            for b in range(b_lo, b_hi):
                if b_max[b] < q_start:
                    continue
                i_lo = b << 6
                i_hi = i_lo + 64
                if i_hi > hi:
                    i_hi = hi
                for i in range(i_lo, i_hi):
                    if ends[i] >= q_start:
                        out.append(items[i])
        return out

    def has_overlap(self, q_start: int, q_end: int) -> bool:
        starts = self.starts
        if not starts:
            return False
        hi = bisect_right(starts, q_end)
        if hi == 0:
            return False
        ends = self.ends
        b_max = self.b_max
        sb_max = self.sb_max
        last_b = (hi - 1) >> 6
        last_sb = last_b >> 6
        for sb in range(last_sb + 1):
            if sb_max[sb] < q_start:
                continue
            b_lo = sb << 6
            b_hi = b_lo + 64
            if b_hi > last_b + 1:
                b_hi = last_b + 1
            for b in range(b_lo, b_hi):
                if b_max[b] < q_start:
                    continue
                i_lo = b << 6
                i_hi = i_lo + 64
                if i_hi > hi:
                    i_hi = hi
                for i in range(i_lo, i_hi):
                    if ends[i] >= q_start:
                        return True
        return False


@dataclass(slots=True)
class _ConnContext:
    stmts: list[_StmtSpan] = field(default_factory=list)
    txn_changes: list[tuple[int, str, EvRef]] = field(default_factory=list)
    active_samples: list[tuple[int, int, str, EvRef]] = field(default_factory=list)
    lock_ctx: list[tuple[int, str, int, str, EvRef]] = field(default_factory=list)  # (ts, ctx, stmt_no, sql_id, ref)
    hold_starts: dict[str, tuple[int, EvRef]] = field(default_factory=dict)  # level_key -> (start_ns, ref)
    hold_spans: list[tuple[str, Interval, EvRef]] = field(default_factory=list)  # (level, iv, acq_ref)
    app_errors: list[tuple[int, int, int, EvRef]] = field(default_factory=list)  # (ts, rc, rcx, ref)
    ckpt_active: list[Interval] = field(default_factory=list)
    # Pre-indexed structures built once in finalize()
    active_ts: list[int] = field(default_factory=list)
    lock_ctx_ts: list[int] = field(default_factory=list)
    app_errors_ts: list[int] = field(default_factory=list)
    holds_by_level: dict[str, _IntervalIndex[tuple[int, Interval]]] = field(default_factory=dict)
    holds_all: _IntervalIndex[tuple[int, Interval]] = field(default_factory=_IntervalIndex.empty)
    stmts_idx: _IntervalIndex[tuple[int, _StmtSpan]] = field(default_factory=_IntervalIndex.empty)
    stmts_by_no: dict[int, tuple[int, _StmtSpan]] = field(default_factory=dict)
    select_stmts_idx: _IntervalIndex[_StmtSpan] = field(default_factory=_IntervalIndex.empty)
    idle_runs_idx: _IntervalIndex[tuple[int, int, EvRef]] = field(default_factory=_IntervalIndex.empty)
    ckpt_idx: _IntervalIndex[Interval] = field(default_factory=_IntervalIndex.empty)

    def finalize(self, proc_id: str, trace: TraceBundle) -> None:
        # 1. Index hold spans by level and overall (preserving original insertion order via idx)
        by_lvl: dict[str, list[tuple[int, int, tuple[int, Interval]]]] = {}
        all_holds: list[tuple[int, int, tuple[int, Interval]]] = []
        for idx, (lvl, iv, _) in enumerate(self.hold_spans):
            entry = (iv.start_ns, iv.end_ns, (idx, iv))
            all_holds.append(entry)
            by_lvl.setdefault(lvl, []).append(entry)
        self.holds_all = _IntervalIndex.build(all_holds)
        self.holds_by_level = {lvl: _IntervalIndex.build(ent) for lvl, ent in by_lvl.items()}

        # 2. Index statements (all + SELECT-only + lookup by stmt_no)
        stmt_entries: list[tuple[int, int, tuple[int, _StmtSpan]]] = []
        select_entries: list[tuple[int, int, _StmtSpan]] = []
        stmts_by_no: dict[int, tuple[int, _StmtSpan]] = {}
        sql_defs = trace.sql_defs
        select_cache: dict[str, bool] = {}
        for idx, sp in enumerate(self.stmts):
            end_ns = sp.end_ns if sp.end_ns is not None else _INF_NS
            stmt_entries.append((sp.start_ns, end_ns, (idx, sp)))
            if sp.stmt_no not in stmts_by_no:
                stmts_by_no[sp.stmt_no] = (idx, sp)
            is_sel = select_cache.get(sp.sql_id)
            if is_sel is None:
                sdef = sql_defs.get((proc_id, sp.sql_id), {})
                is_sel = str(sdef.get("text", "")).strip().upper().startswith("SELECT")
                select_cache[sp.sql_id] = is_sel
            if is_sel:
                select_entries.append((sp.start_ns, end_ns, sp))
        self.stmts_idx = _IntervalIndex.build(stmt_entries)
        self.stmts_by_no = stmts_by_no
        self.select_stmts_idx = _IntervalIndex.build(select_entries)

        # 3. Sort active_samples once and precompute maximal idle-in-txn runs
        if self.active_samples:
            self.active_samples.sort(key=lambda x: x[0])
            self.active_ts = [x[0] for x in self.active_samples]
            idle_entries: list[tuple[int, int, tuple[int, int, EvRef]]] = []
            idle_start_ts: Optional[int] = None
            idle_start_ref: Optional[EvRef] = None
            for ts, active, txn, ref in self.active_samples:
                if active == 0 and (txn == "READ" or txn == "WRITE"):
                    if idle_start_ts is None:
                        idle_start_ts = ts
                        idle_start_ref = ref
                else:
                    if idle_start_ts is not None:
                        idle_entries.append((idle_start_ts, ts, (idle_start_ts, ts, idle_start_ref)))  # type: ignore[arg-type]
                        idle_start_ts = None
                        idle_start_ref = None
            if idle_start_ts is not None:
                idle_entries.append((idle_start_ts, _INF_NS, (idle_start_ts, _INF_NS, idle_start_ref)))  # type: ignore[arg-type]
            self.idle_runs_idx = _IntervalIndex.build(idle_entries)

        # 4. Sort lock_ctx and app_errors once for bisect range queries
        if self.lock_ctx:
            self.lock_ctx.sort(key=lambda x: x[0])
            self.lock_ctx_ts = [x[0] for x in self.lock_ctx]
        if self.app_errors:
            self.app_errors.sort(key=lambda x: x[0])
            self.app_errors_ts = [x[0] for x in self.app_errors]

        # 5. Index ckpt_active intervals
        if self.ckpt_active:
            self.ckpt_idx = _IntervalIndex.build(
                [(iv.start_ns, iv.end_ns, iv) for iv in self.ckpt_active]
            )


_EMPTY_CTX = _ConnContext()


def _build_conn_contexts(merged: MergedTrace) -> tuple[dict[ConnKey, _ConnContext], int]:
    """Scan merged timeline once to extract per-connection stmt/txn/hold history."""
    trace = merged.trace
    ctxs: dict[ConnKey, _ConnContext] = {}
    open_stmts: dict[tuple[ConnKey, int], _StmtSpan] = {}
    open_stmt_counts: dict[ConnKey, int] = {}
    ckpt_open: dict[ConnKey, int] = {}
    max_ts = 0

    def _get(c: ConnKey) -> _ConnContext:
        ctx = ctxs.get(c)
        if ctx is None:
            ctx = _ConnContext()
            ctxs[c] = ctx
        return ctx

    for ev in merged.events:
        if ev.te > max_ts:
            max_ts = ev.te
        if not ev.p:
            continue
        raw = ev.raw
        t = ev.t
        proc_id = ev.p
        file_no = int(raw.get("file_no", 0))
        conn_no = trace.resolve_conn_no(proc_id, int(raw.get("conn_no", 0)), file_no)
        if conn_no <= 0:
            continue
        conn: ConnKey = (proc_id, conn_no)
        cc = _get(conn)

        if t == "stmt_start":
            stmt_no = int(raw.get("stmt_no", 0))
            sql_id = str(raw.get("sql_id", ""))
            span = _StmtSpan(stmt_no=stmt_no, sql_id=sql_id, start_ns=ev.ts, end_ns=None, start_ref=ev.ref)
            cc.stmts.append(span)
            key = (conn, stmt_no)
            if key not in open_stmts:
                open_stmt_counts[conn] = open_stmt_counts.get(conn, 0) + 1
            open_stmts[key] = span
            cc.active_samples.append((ev.ts, int(raw.get("active_after", 1)), str(raw.get("txn", "unk")), ev.ref))

        elif t == "stmt_end":
            stmt_no = int(raw.get("stmt_no", 0))
            span = open_stmts.pop((conn, stmt_no), None)
            if span is not None:
                open_stmt_counts[conn] = max(0, open_stmt_counts.get(conn, 1) - 1)
                span.end_ns = ev.te
                span.end_ref = ev.ref
            cc.active_samples.append((ev.te, int(raw.get("active_after", 0)), str(raw.get("txn", "unk")), ev.ref))

        elif t == "txn":
            to_state = str(raw.get("to", "unk"))
            cc.txn_changes.append((ev.ts, to_state, ev.ref))
            # If no stmt currently open, record active=0 with new txn state
            active_now = open_stmt_counts.get(conn, 0)
            cc.active_samples.append((ev.ts, active_now, to_state, ev.ref))

        elif t == "lock":
            lvl_req = str(raw.get("lvl_req", ""))
            ctx_lvl = str(raw.get("ctx", "N"))
            stmt_no = int(raw.get("stmt_no", 0))
            sql_id = str(raw.get("sql_id", ""))
            cc.lock_ctx.append((ev.ts, ctx_lvl, stmt_no, sql_id, ev.ref))
            cc.active_samples.append((ev.ts, int(raw.get("active", 0)), str(raw.get("txn", "unk")), ev.ref))
            if raw.get("ok"):
                cc.hold_starts[lvl_req] = (ev.te, ev.ref)

        elif t == "unlock" and int(raw.get("rc", 0)) == 0:
            lvl_before = str(raw.get("lvl_before", ""))
            lvl_to = str(raw.get("lvl_to", "NONE"))
            cc.active_samples.append((ev.ts, int(raw.get("active", 0)), str(raw.get("txn", "unk")), ev.ref))
            for lvl_k in list(cc.hold_starts.keys()):
                if lvl_to == "NONE" or lvl_k == lvl_before or lvl_k in ("RESERVED", "PENDING", "EXCLUSIVE"):
                    s_ns, s_ref = cc.hold_starts.pop(lvl_k)
                    cc.hold_spans.append((lvl_k, Interval(s_ns, ev.ts), s_ref))

        elif t == "shm_lock":
            off = int(raw.get("off", 0))
            n = int(raw.get("n", 1))
            fl = frozenset(raw.get("fl", ()))
            ctx_lvl = str(raw.get("ctx", "N"))
            stmt_no = int(raw.get("stmt_no", 0))
            cc.lock_ctx.append((ev.ts, ctx_lvl, stmt_no, "", ev.ref))
            cc.active_samples.append((ev.ts, int(raw.get("active", 0)), str(raw.get("txn", "unk")), ev.ref))
            if raw.get("ok"):
                is_lock = "LOCK" in fl
                is_excl = "EXCLUSIVE" in fl
                mode = "EXCLUSIVE" if is_excl else "SHARED"
                for slot in range(off, off + n):
                    slot_key = f"{WalSlot.slot_name(slot)}:{mode}"
                    if is_lock:
                        cc.hold_starts[slot_key] = (ev.te, ev.ref)
                        if slot == WalSlot.CKPT and is_excl:
                            ckpt_open[conn] = ev.te
                    else:
                        if slot_key in cc.hold_starts:
                            s_ns, s_ref = cc.hold_starts.pop(slot_key)
                            cc.hold_spans.append((slot_key, Interval(s_ns, ev.ts), s_ref))
                        if slot == WalSlot.CKPT and is_excl and conn in ckpt_open:
                            cc.ckpt_active.append(Interval(ckpt_open.pop(conn), ev.ts))

        elif t == "app_error":
            rc = int(raw.get("rc", 0))
            rcx = int(raw.get("rcx", rc))
            cc.app_errors.append((ev.ts, rc, rcx, ev.ref))

    # Close still-open holds and ckpt spans at max_ts, then build per-connection indexes
    for conn, cc in ctxs.items():
        for lvl_k, (s_ns, s_ref) in cc.hold_starts.items():
            cc.hold_spans.append((lvl_k, Interval(s_ns, max_ts), s_ref))
        if conn in ckpt_open:
            cc.ckpt_active.append(Interval(ckpt_open[conn], max_ts))
        cc.finalize(conn[0], trace)

    return ctxs, max_ts


def _hold_span_for(cc: _ConnContext, level: str, ref_iv: Interval, max_ts: int) -> Interval:
    """Find the hold interval for `level` overlapping `ref_iv`."""
    lvl_idx = cc.holds_by_level.get(level)
    if lvl_idx is not None:
        hits = lvl_idx.query(ref_iv.start_ns, ref_iv.end_ns)
        if hits:
            return min(hits, key=lambda x: x[0])[1]
    # Fallback: any write-class or matching hold overlapping ref_iv
    hits = cc.holds_all.query(ref_iv.start_ns, ref_iv.end_ns)
    if hits:
        return min(hits, key=lambda x: x[0])[1]
    return Interval(ref_iv.start_ns, max(ref_iv.end_ns, max_ts))


def _stmt_active_fraction(cc: _ConnContext, hold_iv: Interval, max_ts: int) -> float:
    """Fraction of `hold_iv` during which at least one statement was executing."""
    dur = hold_iv.duration_ns
    if dur <= 0:
        return 0.0
    covered: list[tuple[int, int]] = []
    h_start = hold_iv.start_ns
    h_end = hold_iv.end_ns
    for _, sp in cc.stmts_idx.query(h_start, h_end):
        s = h_start if h_start > sp.start_ns else sp.start_ns
        sp_end = sp.end_ns if sp.end_ns is not None else max_ts
        e = h_end if h_end < sp_end else sp_end
        if e > s:
            covered.append((s, e))
    if not covered:
        # Fallback to active_samples if trace_v2 stmt_start wasn't recorded
        active_ts = cc.active_ts
        if active_ts:
            lo = bisect_left(active_ts, h_start)
            hi = bisect_right(active_ts, h_end)
            if hi > lo:
                samples = cc.active_samples
                pos = sum(1 for i in range(lo, hi) if samples[i][1] > 0)
                return pos / (hi - lo)
        return 0.0
    covered.sort()
    merged_ns = 0
    cs, ce = covered[0]
    for s, e in covered[1:]:
        if s <= ce:
            if e > ce:
                ce = e
        else:
            merged_ns += ce - cs
            cs, ce = s, e
    merged_ns += ce - cs
    return min(1.0, merged_ns / dur)


def _idle_in_txn_ms(cc: _ConnContext, hold_iv: Interval, max_ts: int) -> tuple[float, list[EvRef]]:
    """Compute longest idle-in-transaction duration (active_stmts==0 & txn!=NONE) within hold_iv."""
    h_start = hold_iv.start_ns
    h_end = hold_iv.end_ns
    runs = cc.idle_runs_idx.query(h_start, h_end)
    if not runs:
        return 0.0, []
    best_ns = 0
    refs: list[EvRef] = []
    h_end_capped = h_end if h_end < max_ts else max_ts
    for s_ts, e_ts, ref in runs:
        start_t = h_start if h_start > s_ts else s_ts
        end_t = h_end_capped if e_ts > h_end else e_ts
        if end_t > start_t:
            dur = end_t - start_t
            if dur > best_ns:
                best_ns = dur
            if len(refs) < 4:
                refs.append(ref)
    return best_ns / 1_000_000.0, refs


def _unfinalised_select_ms(
    cc: _ConnContext,
    hold_iv: Interval,
    proc_id: str,
    trace: TraceBundle,
) -> tuple[float, Optional[_StmtSpan]]:
    """Detect unfinalised SELECT cursor held open without stmt_end for >= idle_ms."""
    h_start = hold_iv.start_ns
    h_end = hold_iv.end_ns
    best_ms = 0.0
    best_span: Optional[_StmtSpan] = None
    for sp in cc.select_stmts_idx.query(h_start, h_end):
        end_ns = sp.end_ns if sp.end_ns is not None else h_end
        s = h_start if h_start > sp.start_ns else sp.start_ns
        e = h_end if h_end < end_ns else end_ns
        if e > s:
            dur_ms = (e - s) / 1_000_000.0
            if dur_ms > best_ms:
                best_ms = dur_ms
                best_span = sp
    return best_ms, best_span


def _stmt_count_in_interval(cc: _ConnContext, hold_iv: Interval) -> int:
    """Count distinct statements overlapping hold_iv."""
    return len(cc.stmts_idx.query(hold_iv.start_ns, hold_iv.end_ns))


def _all_conn_blocker_subjects(wait: Wait, trace: TraceBundle, min_overlap_ms: float = 50.0) -> list[dict[str, Any]]:
    seen: set[ConnKey] = set()
    out: list[dict[str, Any]] = []
    for idx, b in enumerate(wait.blockers):
        if isinstance(b.holder, OsHolder) or b.holder in seen:
            continue
        if idx > 0 and b.overlap.duration_ms < min_overlap_ms:
            continue
        seen.add(b.holder)
        out.append(_conn_subject(b.holder, trace))
    return out


def _best_sql_info(
    conn: ConnKey,
    cc: _ConnContext,
    iv: Interval,
    trace: TraceBundle,
) -> Optional[dict[str, Any]]:
    proc_id = conn[0]
    best_ctx = "N"
    best_stmt_no = 0
    best_sql_id = ""
    rank = {"N": 0, "M": 1, "S": 2, "E": 3}

    lock_ctx_ts = cc.lock_ctx_ts
    if lock_ctx_ts:
        lo = bisect_left(lock_ctx_ts, iv.start_ns - 5_000_000)
        hi = bisect_right(lock_ctx_ts, iv.end_ns + 5_000_000)
        lock_ctx = cc.lock_ctx
        for i in range(lo, hi):
            _, ctx_lvl, stmt_no, sql_id, _ = lock_ctx[i]
            if rank.get(ctx_lvl, 0) >= rank.get(best_ctx, 0):
                best_ctx = ctx_lvl
                if stmt_no:
                    best_stmt_no = stmt_no
                if sql_id:
                    best_sql_id = sql_id

    # Lookup sql_id from stmt_no if not on lock event
    if not best_sql_id:
        best_cand: Optional[tuple[int, _StmtSpan]] = None
        if best_stmt_no:
            best_cand = cc.stmts_by_no.get(best_stmt_no)
        ov_hits = cc.stmts_idx.query(iv.start_ns, iv.end_ns)
        if ov_hits:
            ov_first = min(ov_hits, key=lambda x: x[0])
            if best_cand is None or ov_first[0] < best_cand[0]:
                best_cand = ov_first
        if best_cand is not None:
            sp = best_cand[1]
            best_stmt_no = sp.stmt_no
            best_sql_id = sp.sql_id
            if best_ctx == "N":
                best_ctx = "S"

    if not best_sql_id and best_ctx == "N":
        return None
    sdef = trace.sql_defs.get((proc_id, best_sql_id), {})
    return {
        "text": sdef.get("text", ""),
        "ctx_level": best_ctx,
        "stmt_no": best_stmt_no,
        "sql_id": best_sql_id,
    }


def _compute_confidence(
    base: float,
    *,
    limits: list[str],
    ctx_level: str = "S",
    wal_peek_corroborates: bool = False,
    app_error_matches: bool = False,
    os_snapshot_corroborates: bool = False,
    no_app_error: bool = False,
) -> Confidence:
    """Confidence calculus per ARCHITECTURE.md §13."""
    score = base
    factors: list[str] = [f"base:{base:.2f}"]

    if "blind_window" in limits:
        score -= 0.25
        factors.append("blind_window:-0.25")
    if "holder_uninstrumented" in limits:
        score -= 0.20
        factors.append("uninstrumented:-0.20")
    if ctx_level == "M" or "multi_stmt_ctx" in limits:
        score -= 0.15
        factors.append("multi_stmt_ctx:-0.15")
    if "ordering_overlap" in limits:
        score -= 0.10
        factors.append("ordering_overlap:-0.10")
    if no_app_error:
        score -= 0.10
        factors.append("no_app_error:-0.10")
    if "no_os_evidence" in limits:
        score -= 0.35
        factors.append("no_os_evidence:-0.35")

    if wal_peek_corroborates:
        score += 0.10
        factors.append("wal_peek_corroborates:+0.10")
    if app_error_matches:
        score += 0.15
        factors.append("app_error_matches:+0.15")
    if os_snapshot_corroborates:
        score += 0.10
        factors.append("os_snapshot_corroborates:+0.10")

    score = round(max(0.05, min(0.99, score)), 2)
    level: Literal["high", "medium", "low"] = (
        "high" if score >= 0.75 else ("medium" if score >= 0.50 else "low")
    )
    return Confidence(level=level, score=score, factors=factors)


def _match_os_evidence_for_wait(
    wait: Wait,
    trace: TraceBundle,
    config: AnalyzerConfig,
    *,
    os_idx_by_db: Optional[dict[str, _IntervalIndex[Any]]] = None,
    inst_pids: Optional[frozenset[int]] = None,
) -> tuple[list[dict[str, Any]], list[OsHolder]]:
    """Correlate an unexplained wait with `os_snapshot` / `os_fcntl` records."""
    tol_ns = int(config.os_snapshot_window_ms * 1_000_000)
    w_start = wait.first_fail.start_ns - tol_ns
    w_end = (wait.end.end_ns if wait.end is not None else wait.first_fail.end_ns) + tol_ns
    if inst_pids is None:
        inst_pids = frozenset(p.pid for p in trace.processes.values())

    matched_records: list[dict[str, Any]] = []
    holders_by_pid: dict[int, OsHolder] = {}

    if os_idx_by_db is not None:
        db_idx = os_idx_by_db.get(wait.db_id)
        if db_idx is None:
            return matched_records, []
        candidates = db_idx.query(w_start, w_end)
    else:
        candidates = [
            ev
            for ev in trace.os_events
            if not (ev.te < w_start or ev.ts > w_end) and ev.raw.get("db_id") == wait.db_id
        ]

    waiter_pinfo = trace.processes.get(wait.waiter[0])
    waiter_pid = waiter_pinfo.pid if waiter_pinfo is not None else 0

    def _os_lock_compatible(decoded_lock: str) -> bool:
        """True if decoded OS lock can conflict with wait.resource."""
        if wait.resource == "WAL:WRITE":
            return decoded_lock in ("WAL_WRITE", "WAL_RECOVER", "EXCLUSIVE") or not decoded_lock.startswith("WAL_READ")
        return True

    for ev in candidates:
        raw = ev.raw

        if ev.t == "os_snapshot":
            for row in raw.get("locks", []):
                decoded = str(row.get("decoded", ""))
                if not is_blocker_lock(decoded):
                    continue
                if row.get("waiting"):
                    continue
                pid = int(row.get("pid", 0))
                if pid <= 0 or pid == waiter_pid:
                    continue
                if not _os_lock_compatible(decoded):
                    continue
                matched_records.append({
                    "t_ns": ev.ts,
                    "source": "proc_locks",
                    "pid": pid,
                    "range": [int(row.get("start", 0)), int(row.get("end", -1))],
                    "decoded": decoded,
                    "instrumented": pid in inst_pids,
                    "ev_ref": ev.ref,
                })
                if pid not in holders_by_pid:
                    holders_by_pid[pid] = OsHolder(
                        pid=pid,
                        comm=str(row.get("comm", "")),
                        cmdline=str(row.get("cmdline", "")),
                        decoded_lock=decoded,
                        file_kind=str(row.get("file", "db")),
                        source="proc_locks",
                    )

        elif ev.t == "os_fcntl" and int(raw.get("ret", -1)) == 0:
            pid = int(raw.get("pid", 0))
            if pid <= 0 or pid == waiter_pid:
                continue
            matched_records.append({
                "t_ns": ev.ts,
                "source": "ebpf",
                "pid": pid,
                "range": [int(raw.get("start", 0)), int(raw.get("start", 0)) + int(raw.get("len", 0))],
                "decoded": str(raw.get("l_type", "FCNTL")),
                "instrumented": pid in inst_pids,
                "ev_ref": ev.ref,
            })
            if pid not in holders_by_pid:
                holders_by_pid[pid] = OsHolder(
                    pid=pid,
                    comm=str(raw.get("comm", "")),
                    decoded_lock=str(raw.get("l_type", "FCNTL")),
                    file_kind=str(raw.get("file", "db")),
                    tid=int(raw.get("tid", 0)) or None,
                    source="ebpf",
                )

    ordered_holders = sorted(
        holders_by_pid.values(),
        key=lambda h: (h.pid in inst_pids, h.pid),
    )
    return matched_records, ordered_holders


def _conn_subject(conn: ConnKey, trace: TraceBundle) -> dict[str, Any]:
    pinfo = trace.processes.get(conn[0])
    return {
        "kind": "conn",
        "proc_id": conn[0],
        "conn_no": conn[1],
        "key": node_key_str(conn),
        "pid": pinfo.pid if pinfo else 0,
        "tag": trace.conn_tags.get(conn, ""),
    }


def _os_subject(holder: OsHolder, instrumented: bool) -> dict[str, Any]:
    return {
        "kind": "external_proc",
        "pid": holder.pid,
        "comm": holder.comm,
        "cmdline": holder.cmdline,
        "decoded_lock": holder.decoded_lock,
        "instrumented": instrumented,
        "key": f"os:{holder.pid}",
    }


def classify_findings(
    merged: MergedTrace,
    replay: ReplayResult,
    graph: BlockingGraph,
    config: Optional[AnalyzerConfig] = None,
    *,
    use_os: bool = True,
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Run root-cause rules R1-R5, transient_contention, and unknown on replay + graph."""
    cfg = config or AnalyzerConfig()
    trace = merged.trace
    ctxs, max_ts = _build_conn_contexts(merged)
    findings: list[Finding] = []
    all_os_evidence: list[dict[str, Any]] = []
    finding_seq = 0
    transient_waits: list[Wait] = []
    inst_pids = frozenset(p.pid for p in trace.processes.values())

    os_idx_by_db: dict[str, _IntervalIndex[Any]] = {}
    if use_os and trace.os_events:
        os_by_db_raw: dict[str, list[tuple[int, int, Any]]] = {}
        for ev in trace.os_events:
            db_id = ev.raw.get("db_id")
            if db_id is not None:
                os_by_db_raw.setdefault(str(db_id), []).append((ev.ts, ev.te, ev))
        os_idx_by_db = {db_id: _IntervalIndex.build(ent) for db_id, ent in os_by_db_raw.items()}

    def _next_id() -> str:
        nonlocal finding_seq
        finding_seq += 1
        return f"F{finding_seq}"

    # 1. R3 (WAL stale_snapshot_upgrade) from graph.invalidations
    for inv in graph.invalidations:
        inv_cc = ctxs.get(inv.invalidator, _EMPTY_CTX)
        vic_cc = ctxs.get(inv.victim, _EMPTY_CTX)
        sql_info = _best_sql_info(inv.victim, vic_cc, inv.write_acq, trace) or _best_sql_info(
            inv.invalidator, inv_cc, inv.invalidator_write, trace
        )
        ctx_lvl = sql_info["ctx_level"] if sql_info else "N"
        limits: list[str] = []
        if ctx_lvl == "M":
            limits.append("multi_stmt_ctx")
        conf = _compute_confidence(
            0.70,
            limits=limits,
            ctx_level=ctx_lvl,
            wal_peek_corroborates=inv.peek_corroborated,
            app_error_matches=inv.app_error_ref is not None,
            no_app_error=inv.app_error_ref is None,
        )
        facts = [
            Fact(
                text=(
                    f"Connection {node_key_str(inv.victim)} held READ slot {inv.read_slot} and "
                    f"acquired then released WAL:WRITE within {inv.write_rel.end_ns - inv.write_acq.start_ns} ns."
                ),
                events=list(inv.evidence),
            ),
            Fact(
                text=(
                    f"Connection {node_key_str(inv.invalidator)} completed a WAL:WRITE cycle "
                    f"after {node_key_str(inv.victim)}'s read snapshot began."
                ),
                events=list(inv.evidence[1:3]),
            ),
        ]
        if inv.app_error_ref:
            facts.append(Fact(text="Application error SQLITE_BUSY_SNAPSHOT observed after WRITE release.", events=[inv.app_error_ref]))
        inferences = [
            Inference(
                claim=(
                    f"Most likely a WAL stale-snapshot upgrade: {node_key_str(inv.victim)}'s read snapshot "
                    f"was invalidated by {node_key_str(inv.invalidator)}'s concurrent commit."
                ),
                rule="R3",
                basis=[f"f:{i}" for i in range(1, len(facts) + 1)],
            )
        ]
        findings.append(
            Finding(
                id=_next_id(),
                classification="stale_snapshot_upgrade",
                severity="warning",
                confidence=conf,
                subjects={
                    "blocker": _conn_subject(inv.invalidator, trace),
                    "victims": [_conn_subject(inv.victim, trace)],
                },
                facts=facts,
                inferences=inferences,
                sql=sql_info,
                wait_ms=round(max(0, inv.write_rel.end_ns - inv.write_acq.start_ns) / 1_000_000.0, 3),
                explanation=(
                    f"Observed {node_key_str(inv.victim)} acquiring and immediately releasing WAL:WRITE "
                    f"after {node_key_str(inv.invalidator)} committed; consistent with SQLITE_BUSY_SNAPSHOT."
                ),
                remediation=[
                    "Use BEGIN IMMEDIATE for read-then-write transactions to acquire the write lock up front.",
                    "Retry transactions on SQLITE_BUSY_SNAPSHOT (extended code 517).",
                ],
                limits=limits,
            )
        )

    # 2. Evaluate each non-probe Wait
    for w in replay.waits:
        if w.intent == "probe":
            continue

        wait_iv = Interval(w.first_fail.start_ns, w.end.end_ns if w.end else w.first_fail.end_ns)
        wait_ms = w.duration_ms
        waiter_cc = ctxs.get(w.waiter, _EMPTY_CTX)

        # Check rollback R3 (upgrade deadlock avoided: SHARED -> RESERVED failure with 0 sleeps)
        if (
            w.resource == "rollback"
            and w.level_req == "RESERVED"
            and len(w.sleeps) == 0
            and w.blockers
            and w.outcome in ("abandoned", "open_at_end")
        ):
            primary_b = w.blockers[0]
            if not isinstance(primary_b.holder, OsHolder):
                h_conn = primary_b.holder
                has_app_err = False
                if waiter_cc.app_errors_ts:
                    e_lo = bisect_left(waiter_cc.app_errors_ts, wait_iv.end_ns - 200_000_000)
                    e_hi = bisect_right(waiter_cc.app_errors_ts, wait_iv.end_ns + 200_000_000)
                    for i in range(e_lo, e_hi):
                        if (waiter_cc.app_errors[i][1] & 0xFF) == 5:
                            has_app_err = True
                            break
                limits = list(w.limits) + [l for l in primary_b.limits if l not in w.limits]
                conf = _compute_confidence(
                    0.75,
                    limits=limits,
                    app_error_matches=has_app_err,
                )
                sev: Literal["info", "warning", "critical"] = (
                    "info" if all(b.certainty == "possible" for b in w.blockers) else "warning"
                )
                facts = [
                    Fact(
                        text=(
                            f"Connection {node_key_str(w.waiter)} failed RESERVED acquisition with 0 busy-handler sleeps "
                            f"while {node_key_str(h_conn)} held {primary_b.holder_level}."
                        ),
                        events=list(w.attempts[:2]) + list(primary_b.evidence[:2]),
                    )
                ]
                inferences = [
                    Inference(
                        claim=(
                            "Consistent with rollback-mode upgrade conflict where SQLite avoided deadlock "
                            "by returning SQLITE_BUSY immediately without invoking the busy handler."
                        ),
                        rule="R3",
                        basis=["f:1"],
                    )
                ]
                findings.append(
                    Finding(
                        id=_next_id(),
                        classification="stale_snapshot_upgrade",
                        severity=sev,
                        confidence=conf,
                        subjects={
                            "blocker": _conn_subject(h_conn, trace),
                            "victims": [_conn_subject(w.waiter, trace)],
                        },
                        facts=facts,
                        inferences=inferences,
                        sql=_best_sql_info(h_conn, ctxs.get(h_conn, _EMPTY_CTX), wait_iv, trace),
                        wait_ms=round(wait_ms, 3),
                        explanation=(
                            f"Observed immediate SQLITE_BUSY without xSleep for {node_key_str(w.waiter)} "
                            f"upgrading to RESERVED while {node_key_str(h_conn)} held {primary_b.holder_level}."
                        ),
                        remediation=[
                            "Use BEGIN IMMEDIATE for transactions that may write.",
                            "Consider WAL mode to allow concurrent readers and writers.",
                        ],
                        limits=limits,
                    )
                )
                continue

        # False-blame control: very short waits (< min_wait_ms) -> transient_contention (info only)
        if wait_ms < cfg.min_wait_ms:
            transient_waits.append(w)
            continue

        # R5: External holder (unexplained conflict)
        if w.unexplained and not w.blockers:
            os_rows, os_holders = (
                _match_os_evidence_for_wait(w, trace, cfg, os_idx_by_db=os_idx_by_db, inst_pids=inst_pids)
                if use_os
                else ([], [])
            )
            all_os_evidence.extend(os_rows)
            limits = list(w.limits) + ["holder_uninstrumented"]

            if os_holders:
                primary_os = os_holders[0]
                is_mismatch = primary_os.pid in inst_pids
                snap_count = len({r["ev_ref"] for r in os_rows if r["pid"] == primary_os.pid})
                base = 0.80 if snap_count >= 2 else 0.65
                if is_mismatch:
                    limits.append("os_vs_shim_mismatch")
                conf = _compute_confidence(
                    base,
                    limits=limits,
                    os_snapshot_corroborates=snap_count >= 2,
                )
                facts = [
                    Fact(
                        text=(
                            f"Connection {node_key_str(w.waiter)} waited {wait_ms:.1f} ms for {w.resource} ({w.level_req}) "
                            f"with no instrumented conflicting holder in replay."
                        ),
                        events=list(w.attempts[:3]),
                    ),
                    Fact(
                        text=(
                            f"OS lock evidence observed PID {primary_os.pid} ({primary_os.comm or 'unknown'}) "
                            f"holding {primary_os.decoded_lock} across {snap_count} sample(s)."
                        ),
                        events=[r["ev_ref"] for r in os_rows[:3]],
                    ),
                ]
                inferences = [
                    Inference(
                        claim=(
                            "Most likely blocked by an uninstrumented external process holding the OS file lock."
                            if not is_mismatch
                            else "OS lock table shows an instrumented PID holding a lock not reflected in shim replay (os_vs_shim_mismatch)."
                        ),
                        rule="R5",
                        basis=["f:1", "f:2"],
                    )
                ]
                findings.append(
                    Finding(
                        id=_next_id(),
                        classification="external_holder",
                        severity="warning",
                        confidence=conf,
                        subjects={
                            "blocker": _os_subject(primary_os, is_mismatch),
                            "victims": [_conn_subject(w.waiter, trace)],
                        },
                        facts=facts,
                        inferences=inferences,
                        sql=None,
                        wait_ms=round(wait_ms, 3),
                        explanation=(
                            f"Observed unexplained wait of {wait_ms:.1f} ms on {w.resource}; "
                            f"OS snapshots show PID {primary_os.pid} ({primary_os.comm or 'unknown'}) holding {primary_os.decoded_lock}."
                        ),
                        remediation=[
                            f"Inspect external process PID {primary_os.pid} ({primary_os.comm or 'unknown'}) via lsof/fuser and shorten its transaction.",
                            "Instrument all processes accessing the SQLite database for full SQL attribution.",
                        ],
                        limits=limits,
                    )
                )
            else:
                limits.append("no_os_evidence")
                conf = _compute_confidence(0.60, limits=limits)
                facts = [
                    Fact(
                        text=(
                            f"Connection {node_key_str(w.waiter)} waited {wait_ms:.1f} ms for {w.resource} ({w.level_req}) "
                            f"with no instrumented conflicting holder and no corroborating OS snapshot."
                        ),
                        events=list(w.attempts[:3]),
                    )
                ]
                inferences = [
                    Inference(
                        claim="Unexplained conflict: consistent with an uninstrumented external holder or missed events.",
                        rule="R5",
                        basis=["f:1"],
                    )
                ]
                findings.append(
                    Finding(
                        id=_next_id(),
                        classification="external_holder",
                        severity="info",
                        confidence=conf,
                        subjects={
                            "blocker": {"kind": "unknown", "key": "os:unknown"},
                            "victims": [_conn_subject(w.waiter, trace)],
                        },
                        facts=facts,
                        inferences=inferences,
                        sql=None,
                        wait_ms=round(wait_ms, 3),
                        explanation=(
                            f"Observed unexplained conflict of {wait_ms:.1f} ms for {node_key_str(w.waiter)} "
                            f"with no OS lock evidence."
                        ),
                        remediation=[
                            "Run `lockscope sample --db <path>` alongside the workload to capture external OS lock holders.",
                        ],
                        limits=limits,
                    )
                )
            continue

        # Instrumented blocker rules: R4 -> R2 -> R1 -> unknown
        if not w.blockers:
            continue

        # Choose primary blocker (longest overlap / highest certainty)
        primary_b = w.blockers[0]
        if isinstance(primary_b.holder, OsHolder):
            continue
        h_conn: ConnKey = primary_b.holder
        h_cc = ctxs.get(h_conn, _EMPTY_CTX)
        hold_iv = _hold_span_for(h_cc, primary_b.holder_level, wait_iv, max_ts)
        hold_ms = hold_iv.duration_ms
        sql_info = _best_sql_info(h_conn, h_cc, wait_iv, trace)
        ctx_lvl = sql_info["ctx_level"] if sql_info else "N"
        limits = list(w.limits) + [l for l in primary_b.limits if l not in w.limits]
        if ctx_lvl == "M" and "multi_stmt_ctx" not in limits:
            limits.append("multi_stmt_ctx")
        only_possible = all(b.certainty == "possible" for b in w.blockers)

        # R4: wal_checkpoint_starvation
        waiter_holds_ckpt = waiter_cc.ckpt_idx.has_overlap(wait_iv.start_ns, wait_iv.end_ns)
        is_wal_ckpt_wait = (
            waiter_holds_ckpt
            and w.level_req == "EXCLUSIVE"
            and (w.resource.startswith("WAL:READ") or w.resource == "WAL:WRITE")
            and primary_b.holder_level.startswith("READ")
        )
        if is_wal_ckpt_wait and (hold_ms >= cfg.ckpt_reader_ms or wait_ms >= cfg.ckpt_reader_ms):
            wal_sm = replay.wal_states.get(w.db_id)
            peek = wal_sm.peek if wal_sm else None
            peek_ok = bool(peek is not None and not peek.torn and peek.n_backfill < peek.mx_frame)
            conf = _compute_confidence(
                0.78 if peek_ok else 0.65,
                limits=limits,
                ctx_level=ctx_lvl,
                wal_peek_corroborates=peek_ok,
            )
            sev = "info" if only_possible else ("critical" if peek_ok and hold_ms >= 2 * cfg.ckpt_reader_ms else "warning")
            facts = [
                Fact(
                    text=(
                        f"Checkpointer {node_key_str(w.waiter)} held WAL:CKPT and waited {wait_ms:.1f} ms "
                        f"for {w.resource} EXCLUSIVE while {node_key_str(h_conn)} held {primary_b.holder_level} "
                        f"for {hold_ms:.1f} ms."
                    ),
                    events=list(w.attempts[:2]) + list(primary_b.evidence[:2]),
                )
            ]
            if peek is not None:
                facts.append(
                    Fact(
                        text=(
                            f"WAL-index peek observed mx_frame={peek.mx_frame}, "
                            f"n_backfill={peek.n_backfill}, read_marks={list(peek.read_marks)}."
                        ),
                        events=[],
                    )
                )
            inferences = [
                Inference(
                    claim=(
                        f"Most likely WAL checkpoint starvation: long-lived reader {node_key_str(h_conn)} "
                        f"pinned WAL frames and prevented checkpoint backfill."
                    ),
                    rule="R4",
                    basis=[f"f:{i}" for i in range(1, len(facts) + 1)],
                )
            ]
            findings.append(
                Finding(
                    id=_next_id(),
                    classification="wal_checkpoint_starvation",
                    severity=sev,
                    confidence=conf,
                    subjects={
                        "blocker": _conn_subject(h_conn, trace),
                        "blockers": _all_conn_blocker_subjects(w, trace, cfg.min_wait_ms),
                        "victims": [_conn_subject(w.waiter, trace)],
                    },
                    facts=facts,
                    inferences=inferences,
                    sql=sql_info,
                    wait_ms=round(wait_ms, 3),
                    explanation=(
                        f"Observed checkpointer {node_key_str(w.waiter)} blocked on {w.resource} "
                        f"for {wait_ms:.1f} ms by reader {node_key_str(h_conn)} holding {primary_b.holder_level} "
                        f"for {hold_ms:.1f} ms."
                    ),
                    remediation=[
                        "Commit or close long-running read transactions promptly so read-marks can advance.",
                        "Chunk large analytical reads and configure wal_autocheckpoint / journal_size_limit.",
                    ],
                    limits=limits,
                )
            )
            continue

        # R2: idle_transaction (active_stmts==0 & txn!=NONE, or unfinalised SELECT cursor)
        idle_ms, idle_refs = _idle_in_txn_ms(h_cc, hold_iv, max_ts)
        unfin_ms, unfin_span = _unfinalised_select_ms(h_cc, hold_iv, h_conn[0], trace)
        if idle_ms >= cfg.idle_ms or unfin_ms >= cfg.idle_ms:
            is_cursor_variant = unfin_ms >= cfg.idle_ms and idle_ms < cfg.idle_ms
            eff_idle = unfin_ms if is_cursor_variant else idle_ms
            conf = _compute_confidence(
                0.82 if not is_cursor_variant else 0.78,
                limits=limits,
                ctx_level=ctx_lvl,
            )
            sev = "info" if only_possible else ("critical" if wait_ms >= 2 * cfg.idle_ms else "warning")
            if is_cursor_variant and unfin_span is not None:
                fact_txt = (
                    f"Connection {node_key_str(h_conn)} held {primary_b.holder_level} with an unfinalised "
                    f"SELECT statement (stmt_no={unfin_span.stmt_no}) open for {eff_idle:.1f} ms while "
                    f"{node_key_str(w.waiter)} waited {wait_ms:.1f} ms."
                )
                fact_evs = list(w.attempts[:2]) + list(primary_b.evidence[:1]) + [unfin_span.start_ref]
                inf_claim = (
                    f"Most likely an unfinalised SELECT cursor on {node_key_str(h_conn)} kept the lock held."
                )
            else:
                fact_txt = (
                    f"Connection {node_key_str(h_conn)} held {primary_b.holder_level} with active_stmts=0 "
                    f"inside an open transaction for {eff_idle:.1f} ms while {node_key_str(w.waiter)} waited {wait_ms:.1f} ms."
                )
                fact_evs = list(w.attempts[:2]) + list(primary_b.evidence[:1]) + idle_refs
                inf_claim = (
                    f"Most likely an idle-in-transaction holder: {node_key_str(h_conn)} left a transaction open "
                    f"without executing SQL statements."
                )
            findings.append(
                Finding(
                    id=_next_id(),
                    classification="idle_transaction",
                    severity=sev,
                    confidence=conf,
                    subjects={
                        "blocker": _conn_subject(h_conn, trace),
                        "blockers": _all_conn_blocker_subjects(w, trace, cfg.min_wait_ms),
                        "victims": [_conn_subject(w.waiter, trace)],
                    },
                    facts=[Fact(text=fact_txt, events=fact_evs)],
                    inferences=[Inference(claim=inf_claim, rule="R2", basis=["f:1"])],
                    sql=sql_info,
                    wait_ms=round(wait_ms, 3),
                    explanation=fact_txt,
                    remediation=[
                        "Commit or roll back transactions immediately after finishing database work.",
                        "Close/finalize SELECT cursors and use language context managers (with/try-with-resources).",
                    ],
                    limits=limits,
                )
            )
            continue

        # R1: long_write_transaction
        is_write_holder = primary_b.holder_level in _WRITE_HOLD_LEVELS
        active_frac = _stmt_active_fraction(h_cc, hold_iv, max_ts)
        stmt_count = _stmt_count_in_interval(h_cc, hold_iv)
        if (
            is_write_holder
            and (hold_ms >= cfg.long_write_ms or wait_ms >= cfg.long_write_ms)
            and (active_frac >= 0.5 or (stmt_count >= 2 and idle_ms < cfg.idle_ms))
        ):
            conf = _compute_confidence(
                0.85,
                limits=limits,
                ctx_level=ctx_lvl,
            )
            sev = "info" if only_possible else ("critical" if wait_ms >= 2 * cfg.long_write_ms else "warning")
            facts = [
                Fact(
                    text=(
                        f"Connection {node_key_str(h_conn)} held write-class lock {primary_b.holder_level} "
                        f"for {hold_ms:.1f} ms (statement-active fraction {active_frac:.2f}) while "
                        f"{node_key_str(w.waiter)} waited {wait_ms:.1f} ms."
                    ),
                    events=list(w.attempts[:2]) + list(primary_b.evidence[:2]),
                )
            ]
            inferences = [
                Inference(
                    claim=(
                        f"Most likely a long-running write transaction on {node_key_str(h_conn)} "
                        f"actively executing statements while holding the write lock."
                    ),
                    rule="R1",
                    basis=["f:1"],
                )
            ]
            findings.append(
                Finding(
                    id=_next_id(),
                    classification="long_write_transaction",
                    severity=sev,
                    confidence=conf,
                    subjects={
                        "blocker": _conn_subject(h_conn, trace),
                        "blockers": _all_conn_blocker_subjects(w, trace, cfg.min_wait_ms),
                        "victims": [_conn_subject(w.waiter, trace)],
                    },
                    facts=facts,
                    inferences=inferences,
                    sql=sql_info,
                    wait_ms=round(wait_ms, 3),
                    explanation=(
                        f"Observed {node_key_str(w.waiter)} waiting {wait_ms:.1f} ms behind active write "
                        f"holder {node_key_str(h_conn)} ({primary_b.holder_level} held {hold_ms:.1f} ms)."
                    ),
                    remediation=[
                        "Batch or shorten write transactions and move non-DB work outside transactions.",
                        "Configure an appropriate busy_timeout and consider WAL journal mode.",
                    ],
                    limits=limits,
                )
            )
            continue

        # Fallback: resolved healthy-short-hold waits -> transient_contention (info); else unknown
        if w.outcome == "resolved" and hold_ms < min(cfg.long_write_ms, cfg.idle_ms):
            transient_waits.append(w)
            continue

        conf = _compute_confidence(0.55, limits=limits, ctx_level=ctx_lvl)
        sev = "info" if only_possible else "warning"
        findings.append(
            Finding(
                id=_next_id(),
                classification="unknown",
                severity=sev,
                confidence=conf,
                subjects={
                    "blocker": _conn_subject(h_conn, trace),
                    "blockers": _all_conn_blocker_subjects(w, trace, cfg.min_wait_ms),
                    "victims": [_conn_subject(w.waiter, trace)],
                },
                facts=[
                    Fact(
                        text=(
                            f"Connection {node_key_str(w.waiter)} waited {wait_ms:.1f} ms for {w.resource} "
                            f"while {node_key_str(h_conn)} held {primary_b.holder_level} for {hold_ms:.1f} ms."
                        ),
                        events=list(w.attempts[:2]) + list(primary_b.evidence[:2]),
                    )
                ],
                inferences=[
                    Inference(
                        claim="No specific root-cause threshold rule was satisfied; collect additional context.",
                        rule="unknown",
                        basis=["f:1"],
                    )
                ],
                sql=sql_info,
                wait_ms=round(wait_ms, 3),
                explanation=(
                    f"Observed wait of {wait_ms:.1f} ms by {node_key_str(w.waiter)} behind {node_key_str(h_conn)} "
                    f"without matching R1-R5 thresholds."
                ),
                remediation=["Inspect timeline and SQL context for the blocking connection."],
                limits=limits,
            )
        )

    # 3. Summarize short resolved waits as a single transient_contention info finding
    if transient_waits:
        max_tr = max(w.duration_ms for w in transient_waits)
        ev_refs = [w.attempts[0] for w in transient_waits if w.attempts][:5]
        findings.append(
            Finding(
                id=_next_id(),
                classification="transient_contention",
                severity="info",
                confidence=Confidence(level="high", score=0.90, factors=["transient_below_min_wait"]),
                subjects={"victims": [_conn_subject(w.waiter, trace) for w in transient_waits]},
                facts=[
                    Fact(
                        text=(
                            f"Observed {len(transient_waits)} short resolved wait(s) below "
                            f"min_wait_ms ({cfg.min_wait_ms:.1f} ms), max {max_tr:.2f} ms."
                        ),
                        events=ev_refs,
                    )
                ],
                inferences=[],
                sql=None,
                wait_ms=round(max_tr, 3),
                explanation=(
                    f"Observed {len(transient_waits)} transient lock contention event(s) resolved by retry "
                    f"below the {cfg.min_wait_ms:.1f} ms reporting threshold."
                ),
                remediation=[],
                limits=[],
            )
        )

    return findings, all_os_evidence


def analyze_run(
    paths: Path | str | Iterable[Path | str],
    *,
    config: Optional[AnalyzerConfig] = None,
    use_os: bool = True,
    db_filter: Optional[str] = None,
) -> AnalysisReport:
    """End-to-end LockScope analysis pipeline: ingest -> merge -> replay -> graph -> classify."""
    cfg = config or AnalyzerConfig()
    trace = ingest_traces(paths)
    merged = merge_traces(trace, cfg)
    replay = replay_and_reconstruct_waits(merged, cfg)

    if db_filter:
        matching_ids = {
            db_id
            for db_id, info in trace.dbs.items()
            if db_id == db_filter or info.path == db_filter or Path(info.path).name == db_filter
        }
        replay.waits = [w for w in replay.waits if w.db_id in matching_ids]

    graph = build_blocking_graph(merged, replay, cfg)
    findings, os_evidence = classify_findings(merged, replay, graph, cfg, use_os=use_os)

    if isinstance(paths, (str, Path)):
        p = Path(paths)
        run_id = p.name if p.is_dir() else p.stem
    else:
        plist = [Path(x) for x in paths]
        run_id = plist[0].parent.name if plist else "unknown"

    return AnalysisReport(
        run_id=run_id,
        trace=trace,
        merged=merged,
        replay=replay,
        graph=graph,
        findings=findings,
        os_evidence=os_evidence,
        config=cfg,
    )
