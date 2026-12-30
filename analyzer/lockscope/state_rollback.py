"""SQLite rollback-journal lock state machine (ARCHITECTURE.md §5.1, §11, T3-01)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from lockscope.model import ConnKey, EvRef, Event, Interval, RollbackLevel


@dataclass(slots=True, frozen=True)
class RollbackConflict:
    """A conflicting holder observed in RollbackStateMachine."""

    holder: ConnKey
    holder_level: RollbackLevel
    hold_since: Interval
    hold_end: Optional[Interval] = None
    evidence: Optional[EvRef] = None


def levels_conflict(req: RollbackLevel, held: RollbackLevel) -> bool:
    """Exact SQLite rollback conflict matrix (ARCHITECTURE.md §5.1).

    - SHARED blocked by PENDING or EXCLUSIVE
    - RESERVED blocked by RESERVED, PENDING, or EXCLUSIVE
    - EXCLUSIVE (and PENDING) blocked by any SHARED+
    - NONE never conflicts
    """
    if req == RollbackLevel.NONE or held == RollbackLevel.NONE:
        return False
    if req == RollbackLevel.SHARED:
        return held >= RollbackLevel.PENDING
    if req == RollbackLevel.RESERVED:
        return held >= RollbackLevel.RESERVED
    # EXCLUSIVE or PENDING
    return held >= RollbackLevel.SHARED


@dataclass(slots=True)
class _ReleasedHold:
    level: RollbackLevel
    since: Interval
    released: Interval
    evidence: Optional[EvRef]


class RollbackStateMachine:
    """Per-database rollback-journal lock state machine."""

    def __init__(self, db_id: str) -> None:
        self.db_id: str = db_id
        self.level: dict[ConnKey, RollbackLevel] = {}
        self.since: dict[ConnKey, Interval] = {}
        self.acq_ev: dict[ConnKey, EvRef] = {}
        self._recent_releases: dict[ConnKey, _ReleasedHold] = {}
        self.model_divergence: int = 0
        self.divergences: list[dict[str, Any]] = []

    def get_level(self, conn: ConnKey) -> RollbackLevel:
        return self.level.get(conn, RollbackLevel.NONE)

    def _check_shadow(self, conn: ConnKey, ev: Event, in_blind: bool) -> None:
        lvl_before_raw = ev.raw.get("lvl_before")
        if not isinstance(lvl_before_raw, str):
            return
        expected = RollbackLevel.from_str(lvl_before_raw)
        actual = self.get_level(conn)
        if actual != expected:
            if in_blind:
                # Resync after a blind window without counting as a model bug
                if expected == RollbackLevel.NONE:
                    self.level.pop(conn, None)
                    self.since.pop(conn, None)
                    self.acq_ev.pop(conn, None)
                else:
                    self.level[conn] = expected
                    self.since[conn] = ev.interval
                    self.acq_ev[conn] = ev.ref
            else:
                self.model_divergence += 1
                self.divergences.append({
                    "db_id": self.db_id,
                    "conn": conn,
                    "event": ev.ref,
                    "type": ev.t,
                    "model_level": actual.name,
                    "shadow_level": expected.name,
                })

    def conflicts(
        self,
        requester: ConnKey,
        lvl_req: RollbackLevel,
        attempt_iv: Optional[Interval] = None,
    ) -> list[RollbackConflict]:
        """Return all other connections currently (or boundary-overlapping) conflicting with lvl_req."""
        result: list[RollbackConflict] = []
        seen_holders: set[ConnKey] = set()

        for holder, held_lvl in self.level.items():
            if holder == requester:
                continue
            if levels_conflict(lvl_req, held_lvl):
                hold_since = self.since.get(holder, Interval(0, 0))
                if attempt_iv is not None and hold_since.start_ns > attempt_iv.end_ns:
                    continue
                result.append(
                    RollbackConflict(
                        holder=holder,
                        holder_level=held_lvl,
                        hold_since=hold_since,
                        hold_end=None,
                        evidence=self.acq_ev.get(holder),
                    )
                )
                seen_holders.add(holder)

        # Also check recent releases whose [ts, te] release bracket overlaps attempt_iv
        if attempt_iv is not None:
            for holder, rel in self._recent_releases.items():
                if holder == requester or holder in seen_holders:
                    continue
                if not levels_conflict(lvl_req, rel.level):
                    continue
                if rel.released.end_ns >= attempt_iv.start_ns and rel.since.start_ns <= attempt_iv.end_ns:
                    result.append(
                        RollbackConflict(
                            holder=holder,
                            holder_level=rel.level,
                            hold_since=rel.since,
                            hold_end=rel.released,
                            evidence=rel.evidence,
                        )
                    )

        return result

    def apply_lock(self, conn: ConnKey, ev: Event, *, in_blind: bool = False) -> None:
        """Apply a `lock` event to this database's rollback state."""
        self._check_shadow(conn, ev, in_blind)

        lvl_req = RollbackLevel.from_str(str(ev.raw["lvl_req"]))
        ok = bool(ev.raw.get("ok"))
        cur = self.get_level(conn)

        if ok:
            if lvl_req == RollbackLevel.NONE:
                self._release_to(conn, RollbackLevel.NONE, ev)
            else:
                self.level[conn] = lvl_req
                self.since[conn] = ev.interval
                self.acq_ev[conn] = ev.ref
                self._recent_releases.pop(conn, None)
        else:
            # SQLite unixLock: EXCLUSIVE failure while holding RESERVED leaves holder at PENDING!
            if lvl_req == RollbackLevel.EXCLUSIVE and cur == RollbackLevel.RESERVED:
                self.level[conn] = RollbackLevel.PENDING
                self.since[conn] = ev.interval
                self.acq_ev[conn] = ev.ref

    def _release_to(self, conn: ConnKey, lvl_to: RollbackLevel, ev: Event) -> None:
        cur = self.get_level(conn)
        if cur > lvl_to:
            self._recent_releases[conn] = _ReleasedHold(
                level=cur,
                since=self.since.get(conn, ev.interval),
                released=ev.interval,
                evidence=self.acq_ev.get(conn),
            )
        if lvl_to == RollbackLevel.NONE:
            self.level.pop(conn, None)
            self.since.pop(conn, None)
            self.acq_ev.pop(conn, None)
        else:
            self.level[conn] = lvl_to
            if conn not in self.since:
                self.since[conn] = ev.interval
            if conn not in self.acq_ev:
                self.acq_ev[conn] = ev.ref

    def apply_unlock(self, conn: ConnKey, ev: Event, *, in_blind: bool = False) -> None:
        """Apply an `unlock` event to this database's rollback state."""
        self._check_shadow(conn, ev, in_blind)

        rc = int(ev.raw.get("rc", 0))
        if rc != 0:
            return
        lvl_to = RollbackLevel.from_str(str(ev.raw["lvl_to"]))
        self._release_to(conn, lvl_to, ev)

    def apply_file_close(self, conn: ConnKey, ev: Event, *, in_blind: bool = False) -> bool:
        """Synthesize implicit release on `file_close`. Returns True if a lock was released."""
        impl = ev.raw.get("implicit_release")
        if isinstance(impl, dict) and isinstance(impl.get("lvl"), str) and not in_blind:
            shadow_lvl = RollbackLevel.from_str(impl["lvl"])
            actual = self.get_level(conn)
            if actual != shadow_lvl:
                self.model_divergence += 1
                self.divergences.append({
                    "db_id": self.db_id,
                    "conn": conn,
                    "event": ev.ref,
                    "type": "file_close",
                    "model_level": actual.name,
                    "shadow_level": shadow_lvl.name,
                })

        had_lock = self.get_level(conn) > RollbackLevel.NONE
        if had_lock:
            self._release_to(conn, RollbackLevel.NONE, ev)
        return had_lock
