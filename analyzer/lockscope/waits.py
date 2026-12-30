"""State replay and wait-interval reconstruction (ARCHITECTURE.md §12, T3-03)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Optional

from lockscope.config import AnalyzerConfig
from lockscope.merge import (
    MergedTrace,
    cap_certainty,
    in_blind_window,
    interval_certainty,
)
from lockscope.model import (
    BlockerObs,
    Certainty,
    ConnKey,
    EvRef,
    Event,
    Interval,
    RollbackLevel,
    Wait,
    WalSlot,
)
from lockscope.state_rollback import RollbackStateMachine
from lockscope.state_wal import WalStateMachine

SQLITE_BUSY = 5
SQLITE_LOCKED = 6
LS_F_PROBE_HINT = 1 << 1
LS_F_CONN_CLOSING = 1 << 3


@dataclass(slots=True)
class _OpenWaitState:
    wait: Wait
    kind: Literal["rollback", "wal"]
    last_activity_ns: int
    stmt_no: int = 0
    # Rollback fields
    rb_level_req: RollbackLevel = RollbackLevel.NONE
    # WAL fields
    wal_off: int = 0
    wal_n: int = 0
    wal_mode: str = ""


@dataclass(slots=True)
class ReplayResult:
    """Output of replaying a MergedTrace through rollback and WAL state machines."""

    waits: list[Wait] = field(default_factory=list)
    rollback_states: dict[str, RollbackStateMachine] = field(default_factory=dict)
    wal_states: dict[str, WalStateMachine] = field(default_factory=dict)
    probes: list[EvRef] = field(default_factory=list)
    model_divergence: int = 0
    ordering_overlaps: int = 0

    @property
    def unexplained_waits(self) -> list[Wait]:
        return [w for w in self.waits if w.unexplained]


def _wal_resource_name(off: int, n: int) -> str:
    if n == 1:
        return f"WAL:{WalSlot.slot_name(off)}"
    return f"WAL:{WalSlot.slot_name(off)}..{WalSlot.slot_name(off + n - 1)}"


def _is_probe_event(ev: Event) -> bool:
    raw = ev.raw
    if raw.get("probe_hint"):
        return True
    flags = raw.get("flags", 0)
    if isinstance(flags, int) and (flags & (LS_F_PROBE_HINT | LS_F_CONN_CLOSING)):
        return True
    if raw.get("conn_state") == "closing":
        return True
    return False


def _add_or_update_blocker(
    wait: Wait,
    holder: ConnKey,
    holder_level: str,
    overlap: Interval,
    certainty: Certainty,
    evidence: Optional[EvRef],
    limits: list[str],
) -> None:
    for obs in wait.blockers:
        if obs.holder == holder and obs.holder_level == holder_level:
            obs.overlap = Interval(
                min(obs.overlap.start_ns, overlap.start_ns),
                max(obs.overlap.end_ns, overlap.end_ns),
            )
            if evidence and evidence not in obs.evidence:
                obs.evidence.append(evidence)
            for lim in limits:
                if lim not in obs.limits:
                    obs.limits.append(lim)
            # Upgrade certainty if a subsequent observation is more certain and not capped
            rank = {"unattributed": 0, "possible": 1, "probable": 2, "exact": 3}
            if "blind_window" in obs.limits:
                obs.certainty = cap_certainty(obs.certainty, "possible")
            elif rank[certainty] > rank[obs.certainty]:
                obs.certainty = certainty
            return

    ev_list = [evidence] if evidence else []
    wait.blockers.append(
        BlockerObs(
            holder=holder,
            holder_level=holder_level,
            overlap=overlap,
            certainty=certainty,
            evidence=ev_list,
            limits=list(limits),
        )
    )


def _evaluate_wait_blockers(
    ow: _OpenWaitState,
    sample_iv: Interval,
    rb_states: dict[str, RollbackStateMachine],
    wal_states: dict[str, WalStateMachine],
    merged: MergedTrace,
) -> tuple[bool, int]:
    """Evaluate conflicting holders for an open wait at sample_iv.

    Returns (found_any_blocker, ordering_overlap_count).
    """
    wait = ow.wait
    blind = in_blind_window(sample_iv, merged.trace.integrity.blind_windows)
    found = False
    overlaps = 0

    if ow.kind == "rollback":
        sm = rb_states.get(wait.db_id)
        if sm is not None:
            conflicts = sm.conflicts(wait.waiter, ow.rb_level_req, attempt_iv=sample_iv)
            for c in conflicts:
                cert = interval_certainty(sample_iv, c.hold_since, c.hold_end)
                if cert is None:
                    continue
                limits: list[str] = []
                if cert in ("probable", "possible"):
                    overlaps += 1
                    limits.append("ordering_overlap")
                if blind:
                    cert = cap_certainty(cert, "possible")
                    limits.append("blind_window")
                _add_or_update_blocker(
                    wait,
                    holder=c.holder,
                    holder_level=c.holder_level.name,
                    overlap=sample_iv,
                    certainty=cert,
                    evidence=c.evidence,
                    limits=limits,
                )
                found = True
    else:
        sm_w = wal_states.get(wait.db_id)
        if sm_w is not None:
            conflicts = sm_w.conflicts(
                wait.waiter, ow.wal_off, ow.wal_n, ow.wal_mode, attempt_iv=sample_iv
            )
            for c in conflicts:
                cert = interval_certainty(sample_iv, c.hold_since, c.hold_end)
                if cert is None:
                    continue
                limits = []
                if cert in ("probable", "possible"):
                    overlaps += 1
                    limits.append("ordering_overlap")
                if blind:
                    cert = cap_certainty(cert, "possible")
                    limits.append("blind_window")
                _add_or_update_blocker(
                    wait,
                    holder=c.holder,
                    holder_level=c.holder_level,
                    overlap=sample_iv,
                    certainty=cert,
                    evidence=c.evidence,
                    limits=limits,
                )
                found = True

    if blind and "blind_window" not in wait.limits:
        wait.limits.append("blind_window")
    return found, overlaps


def replay_and_reconstruct_waits(
    merged: MergedTrace,
    config: Optional[AnalyzerConfig] = None,
) -> ReplayResult:
    """Replay merged events through rollback & WAL state machines and reconstruct Waits."""
    cfg = config or AnalyzerConfig()
    trace = merged.trace
    blind_windows = trace.integrity.blind_windows

    result = ReplayResult()
    open_waits: dict[tuple[ConnKey, str, str], _OpenWaitState] = {}
    max_sleep_us_by_conn: dict[ConnKey, int] = {}
    wait_seq = 0

    def _get_rb(db_id: str) -> RollbackStateMachine:
        sm = result.rollback_states.get(db_id)
        if sm is None:
            sm = RollbackStateMachine(db_id)
            result.rollback_states[db_id] = sm
        return sm

    def _get_wal(db_id: str) -> WalStateMachine:
        sm = result.wal_states.get(db_id)
        if sm is None:
            sm = WalStateMachine(db_id)
            result.wal_states[db_id] = sm
        return sm

    def _close_wait(
        key: tuple[ConnKey, str, str],
        outcome: Literal["resolved", "abandoned", "timeout_inferred", "open_at_end"],
        end_iv: Optional[Interval],
    ) -> None:
        ow = open_waits.pop(key, None)
        if ow is None:
            return
        ow.wait.outcome = outcome
        ow.wait.end = end_iv
        result.waits.append(ow.wait)

    def _check_timeout_for_conn(conn: ConnKey, now_ns: int) -> None:
        max_sleep_ms = max_sleep_us_by_conn.get(conn, 0) / 1000.0
        gap_ms = max(cfg.abandon_gap_ms, cfg.abandon_sleep_mult * max_sleep_ms)
        gap_ns = int(gap_ms * 1_000_000)
        to_close = [
            key
            for key, ow in open_waits.items()
            if key[0] == conn and now_ns - ow.last_activity_ns > gap_ns
        ]
        for key in to_close:
            ow = open_waits[key]
            _close_wait(key, "timeout_inferred", Interval(ow.last_activity_ns, ow.last_activity_ns))

    def _reevaluate_db_waits(db_id: str, ev_iv: Interval) -> None:
        for (_, w_db_id, _), ow in open_waits.items():
            if w_db_id != db_id:
                continue
            _, overlaps = _evaluate_wait_blockers(
                ow, ev_iv, result.rollback_states, result.wal_states, merged
            )
            result.ordering_overlaps += overlaps

    for ev in merged.events:
        if not ev.p:
            # OS/eBPF events do not advance instrumented state machines directly here
            continue

        proc_id = ev.p
        raw = ev.raw
        t = ev.t
        file_no = int(raw.get("file_no", 0))
        db_no = int(raw.get("db_no", 0))
        conn_no = trace.resolve_conn_no(proc_id, int(raw.get("conn_no", 0)), file_no)
        db_id = trace.resolve_db_id(proc_id, db_no, file_no)
        conn: ConnKey = (proc_id, conn_no)

        if conn_no > 0:
            _check_timeout_for_conn(conn, ev.ts)

        ev_in_blind = in_blind_window(ev.interval, blind_windows, proc_id=proc_id)

        if t == "chkres":
            result.probes.append(ev.ref)
            continue

        elif t == "lock" and db_id is not None:
            sm = _get_rb(db_id)
            lvl_req = RollbackLevel.from_str(str(raw["lvl_req"]))
            ok = bool(raw.get("ok"))
            rc_primary = int(raw.get("rc", 0)) & 0xFF
            resource = "rollback"
            wkey = (conn, db_id, resource)

            if ok:
                sm.apply_lock(conn, ev, in_blind=ev_in_blind)
                # Resolve open rollback wait if acquired level >= requested level
                ow = open_waits.get(wkey)
                if ow is not None and lvl_req >= ow.rb_level_req:
                    _close_wait(wkey, "resolved", ev.interval)
                _reevaluate_db_waits(db_id, ev.interval)
            else:
                if rc_primary in (SQLITE_BUSY, SQLITE_LOCKED):
                    ow = open_waits.get(wkey)
                    if ow is None:
                        wait_seq += 1
                        intent: Literal["wait", "probe"] = "probe" if _is_probe_event(ev) else "wait"
                        w = Wait(
                            id=f"W{wait_seq}",
                            waiter=conn,
                            db_id=db_id,
                            resource=resource,
                            level_req=lvl_req.name,
                            first_fail=ev.interval,
                            attempts=[ev.ref],
                            intent=intent,
                        )
                        ow = _OpenWaitState(
                            wait=w,
                            kind="rollback",
                            last_activity_ns=ev.te,
                            stmt_no=int(raw.get("stmt_no", 0)),
                            rb_level_req=lvl_req,
                        )
                        open_waits[wkey] = ow
                    else:
                        ow.wait.attempts.append(ev.ref)
                        ow.last_activity_ns = ev.te
                        if ow.wait.intent == "probe":
                            ow.wait.intent = "wait"

                    found, overlaps = _evaluate_wait_blockers(
                        ow, ev.interval, result.rollback_states, result.wal_states, merged
                    )
                    result.ordering_overlaps += overlaps
                    if not found and not ow.wait.blockers:
                        ow.wait.unexplained = True

                # Apply failure state transition (e.g. RESERVED -> PENDING on EXCLUSIVE fail)
                sm.apply_lock(conn, ev, in_blind=ev_in_blind)
                _reevaluate_db_waits(db_id, ev.interval)

        elif t == "unlock" and db_id is not None:
            sm = _get_rb(db_id)
            sm.apply_unlock(conn, ev, in_blind=ev_in_blind)
            _reevaluate_db_waits(db_id, ev.interval)

        elif t == "shm_lock" and db_id is not None:
            sm_w = _get_wal(db_id)
            off = int(raw["off"])
            n = int(raw["n"])
            fl = frozenset(raw["fl"])
            ok = bool(raw.get("ok"))
            rc_primary = int(raw.get("rc", 0)) & 0xFF
            is_lock = "LOCK" in fl
            mode = "EXCLUSIVE" if "EXCLUSIVE" in fl else "SHARED"
            resource = _wal_resource_name(off, n)
            wkey = (conn, db_id, resource)

            if ok:
                sm_w.apply_shm_lock(conn, ev, in_blind=ev_in_blind)
                if is_lock:
                    ow = open_waits.get(wkey)
                    if ow is not None:
                        _close_wait(wkey, "resolved", ev.interval)
                _reevaluate_db_waits(db_id, ev.interval)
            else:
                if is_lock and rc_primary in (SQLITE_BUSY, SQLITE_LOCKED):
                    ow = open_waits.get(wkey)
                    if ow is None:
                        wait_seq += 1
                        intent = "probe" if _is_probe_event(ev) else "wait"
                        w = Wait(
                            id=f"W{wait_seq}",
                            waiter=conn,
                            db_id=db_id,
                            resource=resource,
                            level_req=mode,
                            first_fail=ev.interval,
                            attempts=[ev.ref],
                            intent=intent,
                        )
                        ow = _OpenWaitState(
                            wait=w,
                            kind="wal",
                            last_activity_ns=ev.te,
                            stmt_no=int(raw.get("stmt_no", 0)),
                            wal_off=off,
                            wal_n=n,
                            wal_mode=mode,
                        )
                        open_waits[wkey] = ow
                    else:
                        ow.wait.attempts.append(ev.ref)
                        ow.last_activity_ns = ev.te
                        if ow.wait.intent == "probe":
                            ow.wait.intent = "wait"

                    found, overlaps = _evaluate_wait_blockers(
                        ow, ev.interval, result.rollback_states, result.wal_states, merged
                    )
                    result.ordering_overlaps += overlaps
                    if not found and not ow.wait.blockers:
                        ow.wait.unexplained = True

                sm_w.apply_shm_lock(conn, ev, in_blind=ev_in_blind)

        elif t == "wal_peek" and db_id is not None:
            _get_wal(db_id).apply_wal_peek(ev)

        elif t == "shm_unmap" and db_id is not None:
            if _get_wal(db_id).apply_shm_unmap(conn, ev, in_blind=ev_in_blind):
                _reevaluate_db_waits(db_id, ev.interval)

        elif t == "sleep" and conn_no > 0:
            us = int(raw.get("us", 0))
            if us > max_sleep_us_by_conn.get(conn, 0):
                max_sleep_us_by_conn[conn] = us
            for key, ow in open_waits.items():
                if key[0] == conn:
                    ow.wait.sleeps.append(ev.ref)
                    ow.last_activity_ns = max(ow.last_activity_ns, ev.te)
                    if ow.wait.intent == "probe":
                        ow.wait.intent = "wait"

        elif t == "app_error" and conn_no > 0:
            rc_primary = int(raw.get("rc", 0)) & 0xFF
            if rc_primary in (SQLITE_BUSY, SQLITE_LOCKED):
                to_abandon = [k for k in open_waits if k[0] == conn]
                for key in to_abandon:
                    open_waits[key].wait.intent = "wait"
                    _close_wait(key, "abandoned", ev.interval)

        elif t == "stmt_end" and conn_no > 0:
            stmt_no = int(raw.get("stmt_no", 0))
            to_abandon = [
                k for k, ow in open_waits.items()
                if k[0] == conn and (ow.stmt_no == 0 or ow.stmt_no == stmt_no)
            ]
            for key in to_abandon:
                _close_wait(key, "abandoned", ev.interval)

        elif t == "conn_close" and conn_no > 0:
            to_abandon = [k for k in open_waits if k[0] == conn]
            for key in to_abandon:
                _close_wait(key, "abandoned", ev.interval)

        elif t == "file_close" and db_id is not None:
            rb_rel = _get_rb(db_id).apply_file_close(conn, ev, in_blind=ev_in_blind)
            wal_rel = _get_wal(db_id).apply_file_close(conn, ev, in_blind=ev_in_blind)
            if rb_rel or wal_rel:
                _reevaluate_db_waits(db_id, ev.interval)

    # Close any waits still open at the end of the trace
    for key in list(open_waits.keys()):
        ow = open_waits[key]
        _close_wait(key, "open_at_end", Interval(ow.last_activity_ns, ow.last_activity_ns))

    # Aggregate model divergence across all state machines
    total_div = sum(sm.model_divergence for sm in result.rollback_states.values()) + sum(
        sm.model_divergence for sm in result.wal_states.values()
    )
    result.model_divergence = total_div
    trace.integrity.model_divergence += total_div
    trace.integrity.ordering_overlaps += result.ordering_overlaps

    return result
