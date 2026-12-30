"""SQLite WAL shared-memory lock state machine (ARCHITECTURE.md §5.2, §11, T3-02)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from lockscope.model import (
    ConnKey,
    EvRef,
    Event,
    Interval,
    LEGAL_SHM_FLAGS,
    WalPeek,
    WalSlot,
)


@dataclass(slots=True, frozen=True)
class WalConflict:
    """A conflicting WAL slot holder observed in WalStateMachine."""

    slot: int
    holder: ConnKey
    holder_mode: str  # "EXCLUSIVE" | "SHARED"
    hold_since: Interval
    hold_end: Optional[Interval] = None
    evidence: Optional[EvRef] = None

    @property
    def holder_level(self) -> str:
        return f"{WalSlot.slot_name(self.slot)}:{self.holder_mode}"


@dataclass(slots=True)
class _ReleasedWalHold:
    since: Interval
    released: Interval
    evidence: Optional[EvRef]


class WalStateMachine:
    """Per-database WAL 8-slot shared-memory lock state machine."""

    def __init__(self, db_id: str) -> None:
        self.db_id: str = db_id
        self.excl: list[Optional[ConnKey]] = [None] * 8
        self.shared: list[set[ConnKey]] = [set() for _ in range(8)]
        self.since: dict[tuple[int, ConnKey, str], Interval] = {}
        self.acq_ev: dict[tuple[int, ConnKey, str], EvRef] = {}
        self._recent_releases: dict[tuple[int, ConnKey, str], _ReleasedWalHold] = {}
        self.peek: Optional[WalPeek] = None
        self.model_divergence: int = 0
        self.divergences: list[dict[str, Any]] = []

    def conn_masks(self, conn: ConnKey) -> tuple[int, int]:
        """Return (shared_mask, excl_mask) 8-bit bitmasks currently held by conn."""
        s_mask = 0
        e_mask = 0
        for slot in range(8):
            if conn in self.shared[slot]:
                s_mask |= 1 << slot
            if self.excl[slot] == conn:
                e_mask |= 1 << slot
        return s_mask, e_mask

    def _resync_conn_masks(self, conn: ConnKey, s_mask: int, e_mask: int, ev: Event) -> None:
        for slot in range(8):
            bit = 1 << slot
            if s_mask & bit:
                if conn not in self.shared[slot]:
                    self.shared[slot].add(conn)
                    self.since[(slot, conn, "SHARED")] = ev.interval
                    self.acq_ev[(slot, conn, "SHARED")] = ev.ref
            else:
                self.shared[slot].discard(conn)
                self.since.pop((slot, conn, "SHARED"), None)
                self.acq_ev.pop((slot, conn, "SHARED"), None)

            if e_mask & bit:
                if self.excl[slot] != conn:
                    self.excl[slot] = conn
                    self.since[(slot, conn, "EXCLUSIVE")] = ev.interval
                    self.acq_ev[(slot, conn, "EXCLUSIVE")] = ev.ref
            else:
                if self.excl[slot] == conn:
                    self.excl[slot] = None
                    self.since.pop((slot, conn, "EXCLUSIVE"), None)
                    self.acq_ev.pop((slot, conn, "EXCLUSIVE"), None)

    def _check_shadow(self, conn: ConnKey, ev: Event, in_blind: bool) -> None:
        s_shadow = ev.raw.get("shadow_shared")
        e_shadow = ev.raw.get("shadow_excl")
        if not isinstance(s_shadow, int) or not isinstance(e_shadow, int):
            return
        cur_s, cur_e = self.conn_masks(conn)
        if cur_s != s_shadow or cur_e != e_shadow:
            if in_blind:
                self._resync_conn_masks(conn, s_shadow, e_shadow, ev)
            else:
                self.model_divergence += 1
                self.divergences.append({
                    "db_id": self.db_id,
                    "conn": conn,
                    "event": ev.ref,
                    "type": ev.t,
                    "model_shared": cur_s,
                    "shadow_shared": s_shadow,
                    "model_excl": cur_e,
                    "shadow_excl": e_shadow,
                })

    def conflicts(
        self,
        requester: ConnKey,
        off: int,
        n: int,
        mode: str,
        attempt_iv: Optional[Interval] = None,
    ) -> list[WalConflict]:
        """Return all conflicting holders across slots [off, off + n)."""
        if not (0 <= off < 8 and n >= 1 and off + n <= 8):
            raise ValueError(f"illegal WAL slot range off={off}, n={n}")
        if mode not in ("SHARED", "EXCLUSIVE"):
            raise ValueError(f"illegal WAL lock mode {mode!r}")

        result: list[WalConflict] = []
        seen: set[tuple[int, ConnKey, str]] = set()

        for slot in range(off, off + n):
            # EXCLUSIVE holder conflicts with both SHARED and EXCLUSIVE requests
            eh = self.excl[slot]
            if eh is not None and eh != requester:
                key = (slot, eh, "EXCLUSIVE")
                hold_since = self.since.get(key, Interval(0, 0))
                if attempt_iv is None or hold_since.start_ns <= attempt_iv.end_ns:
                    result.append(
                        WalConflict(
                            slot=slot,
                            holder=eh,
                            holder_mode="EXCLUSIVE",
                            hold_since=hold_since,
                            hold_end=None,
                            evidence=self.acq_ev.get(key),
                        )
                    )
                    seen.add(key)

            # SHARED holders conflict only with EXCLUSIVE requests
            if mode == "EXCLUSIVE":
                for sh in sorted(self.shared[slot]):
                    if sh == requester:
                        continue
                    key = (slot, sh, "SHARED")
                    hold_since = self.since.get(key, Interval(0, 0))
                    if attempt_iv is None or hold_since.start_ns <= attempt_iv.end_ns:
                        result.append(
                            WalConflict(
                                slot=slot,
                                holder=sh,
                                holder_mode="SHARED",
                                hold_since=hold_since,
                                hold_end=None,
                                evidence=self.acq_ev.get(key),
                            )
                        )
                        seen.add(key)

        # Boundary-overlap check against recent releases
        if attempt_iv is not None:
            for (slot, holder, held_mode), rel in self._recent_releases.items():
                if not (off <= slot < off + n):
                    continue
                if holder == requester or (slot, holder, held_mode) in seen:
                    continue
                if mode == "SHARED" and held_mode != "EXCLUSIVE":
                    continue
                if rel.released.end_ns >= attempt_iv.start_ns and rel.since.start_ns <= attempt_iv.end_ns:
                    result.append(
                        WalConflict(
                            slot=slot,
                            holder=holder,
                            holder_mode=held_mode,
                            hold_since=rel.since,
                            hold_end=rel.released,
                            evidence=rel.evidence,
                        )
                    )

        return result

    def apply_shm_lock(self, conn: ConnKey, ev: Event, *, in_blind: bool = False) -> None:
        """Apply a `shm_lock` event (expanding n >= 1 across off..off+n-1)."""
        off = int(ev.raw["off"])
        n = int(ev.raw["n"])
        fl = frozenset(ev.raw["fl"])
        if fl not in LEGAL_SHM_FLAGS:
            raise ValueError(f"illegal shm_lock flags: {ev.raw['fl']!r}")
        if not (0 <= off < 8 and n >= 1 and off + n <= 8):
            raise ValueError(f"illegal shm_lock range: off={off}, n={n}")

        self._check_shadow(conn, ev, in_blind)

        if not ev.raw.get("ok"):
            return

        is_lock = "LOCK" in fl
        is_excl = "EXCLUSIVE" in fl

        for slot in range(off, off + n):
            if is_lock and is_excl:
                self.excl[slot] = conn
                key = (slot, conn, "EXCLUSIVE")
                self.since[key] = ev.interval
                self.acq_ev[key] = ev.ref
                self._recent_releases.pop(key, None)
            elif is_lock and not is_excl:
                self.shared[slot].add(conn)
                key = (slot, conn, "SHARED")
                self.since[key] = ev.interval
                self.acq_ev[key] = ev.ref
                self._recent_releases.pop(key, None)
            elif not is_lock and is_excl:
                key = (slot, conn, "EXCLUSIVE")
                if self.excl[slot] == conn:
                    self._recent_releases[key] = _ReleasedWalHold(
                        since=self.since.pop(key, ev.interval),
                        released=ev.interval,
                        evidence=self.acq_ev.pop(key, None),
                    )
                    self.excl[slot] = None
            else:
                key = (slot, conn, "SHARED")
                if conn in self.shared[slot]:
                    self._recent_releases[key] = _ReleasedWalHold(
                        since=self.since.pop(key, ev.interval),
                        released=ev.interval,
                        evidence=self.acq_ev.pop(key, None),
                    )
                    self.shared[slot].discard(conn)

    def apply_wal_peek(self, ev: Event) -> None:
        """Update the latest WAL-index header peek for this database."""
        raw = ev.raw
        marks_raw = list(raw.get("read_marks", [0, 0, 0, 0, 0]))
        while len(marks_raw) < 5:
            marks_raw.append(0)
        marks = (
            int(marks_raw[0]),
            int(marks_raw[1]),
            int(marks_raw[2]),
            int(marks_raw[3]),
            int(marks_raw[4]),
        )
        self.peek = WalPeek(
            ts=ev.ts,
            mx_frame=int(raw.get("mx_frame", 0)),
            n_backfill=int(raw.get("n_backfill", 0)),
            n_backfill_attempted=int(raw.get("n_backfill_attempted", raw.get("n_backfill", 0))),
            read_marks=marks,
            i_change=int(raw.get("i_change", 0)),
            torn=bool(raw.get("torn", False)),
        )

    def release_all_for_conn(self, conn: ConnKey, ev: Event, *, in_blind: bool = False) -> bool:
        """Release all WAL slots held by conn (e.g. on file_close or shm_unmap(delete=1))."""
        impl = ev.raw.get("implicit_release")
        if isinstance(impl, dict) and not in_blind:
            s_shadow = impl.get("shm_shared")
            e_shadow = impl.get("shm_excl")
            if isinstance(s_shadow, int) and isinstance(e_shadow, int):
                cur_s, cur_e = self.conn_masks(conn)
                if cur_s != s_shadow or cur_e != e_shadow:
                    self.model_divergence += 1
                    self.divergences.append({
                        "db_id": self.db_id,
                        "conn": conn,
                        "event": ev.ref,
                        "type": ev.t,
                        "model_shared": cur_s,
                        "shadow_shared": s_shadow,
                        "model_excl": cur_e,
                        "shadow_excl": e_shadow,
                    })

        released_any = False
        for slot in range(8):
            if self.excl[slot] == conn:
                key = (slot, conn, "EXCLUSIVE")
                self._recent_releases[key] = _ReleasedWalHold(
                    since=self.since.pop(key, ev.interval),
                    released=ev.interval,
                    evidence=self.acq_ev.pop(key, None),
                )
                self.excl[slot] = None
                released_any = True
            if conn in self.shared[slot]:
                key = (slot, conn, "SHARED")
                self._recent_releases[key] = _ReleasedWalHold(
                    since=self.since.pop(key, ev.interval),
                    released=ev.interval,
                    evidence=self.acq_ev.pop(key, None),
                )
                self.shared[slot].discard(conn)
                released_any = True
        return released_any

    def apply_file_close(self, conn: ConnKey, ev: Event, *, in_blind: bool = False) -> bool:
        return self.release_all_for_conn(conn, ev, in_blind=in_blind)

    def apply_shm_unmap(self, conn: ConnKey, ev: Event, *, in_blind: bool = False) -> bool:
        if int(ev.raw.get("delete", 0)) == 1:
            return self.release_all_for_conn(conn, ev, in_blind=in_blind)
        return False
