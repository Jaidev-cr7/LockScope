"""Frozen internal data model for LockScope analyzer (Contract v1, T0-03)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Literal, Optional

SCHEMA_VERSION = 1
REPORT_SCHEMA = "lockscope.report/1"


class RollbackLevel(IntEnum):
    NONE = 0
    SHARED = 1
    RESERVED = 2
    PENDING = 3
    EXCLUSIVE = 4

    @classmethod
    def from_str(cls, name: str) -> "RollbackLevel":
        return cls[name.upper()]

    def to_str(self) -> str:
        return self.name


class WalSlot(IntEnum):
    WRITE = 0
    CKPT = 1
    RECOVER = 2
    READ0 = 3
    READ1 = 4
    READ2 = 5
    READ3 = 6
    READ4 = 7

    @classmethod
    def slot_name(cls, slot: int) -> str:
        if 0 <= slot <= 7:
            return cls(slot).name
        return f"SLOT_{slot}"


LEGAL_SHM_FLAGS: frozenset[frozenset[str]] = frozenset({
    frozenset({"LOCK", "SHARED"}),
    frozenset({"LOCK", "EXCLUSIVE"}),
    frozenset({"UNLOCK", "SHARED"}),
    frozenset({"UNLOCK", "EXCLUSIVE"}),
})

ConnKey = tuple[str, int]  # (proc_id, conn_no)
EvRef = str  # "<proc_id>:<seq>"
Certainty = Literal["exact", "probable", "possible", "unattributed"]


@dataclass(slots=True, frozen=True)
class Interval:
    """Monotonic nanosecond interval [start_ns, end_ns]."""

    start_ns: int
    end_ns: int

    def definitely_before(self, other: "Interval") -> bool:
        return self.end_ns < other.start_ns

    def definitely_after(self, other: "Interval") -> bool:
        return self.start_ns > other.end_ns

    def possibly_overlaps(self, other: "Interval") -> bool:
        return not (self.end_ns < other.start_ns or other.end_ns < self.start_ns)

    def definitely_overlaps(self, other: "Interval") -> bool:
        """True if every point in self overlaps with a hold certain across other."""
        return self.start_ns >= other.start_ns and self.end_ns <= other.end_ns

    @property
    def duration_ns(self) -> int:
        return max(0, self.end_ns - self.start_ns)

    @property
    def duration_ms(self) -> float:
        return self.duration_ns / 1_000_000.0


@dataclass(slots=True)
class ProcessInfo:
    proc_id: str
    boot_id: str
    pid: int
    start_ticks: int
    exe: str = ""
    argv0: str = ""
    pidns: str = ""
    mono_ns: int = 0
    real_ns: int = 0
    sqlite_ver: str = ""
    base_vfs: str = ""
    mode: str = "record"
    features: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    ended: Literal["clean", "crashed", "recovered", "unknown"] = "unknown"
    events_emitted: int = 0
    events_dropped: int = 0
    instrumented: bool = True


@dataclass(slots=True)
class DbInfo:
    db_id: str
    path: str
    dev: int = 0
    ino: int = 0
    journal_mode: str = "unknown"


@dataclass(slots=True)
class Event:
    v: int
    t: str
    seq: int
    ts: int
    te: int
    p: str = ""
    src: str = ""
    tid: int = 0
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def ref(self) -> EvRef:
        owner = self.p if self.p else self.src
        return f"{owner}:{self.seq}"

    @property
    def interval(self) -> Interval:
        return Interval(self.ts, self.te)

    @property
    def t_eff(self) -> int:
        """Effective merge timestamp: te for successful acquires, ts for releases/failures."""
        if self.t == "lock" and self.raw.get("ok"):
            return self.te
        if self.t == "shm_lock" and self.raw.get("ok") and "LOCK" in self.raw.get("fl", ()):
            return self.te
        return self.ts


@dataclass(slots=True)
class WalPeek:
    ts: int
    mx_frame: int
    n_backfill: int
    n_backfill_attempted: int
    read_marks: tuple[int, int, int, int, int]
    i_change: int
    torn: bool = False


@dataclass(slots=True)
class OsHolder:
    pid: int
    comm: str = ""
    cmdline: str = ""
    decoded_lock: str = ""
    file_kind: str = "db"
    tid: Optional[int] = None
    source: str = "proc_locks"


@dataclass(slots=True)
class BlockerObs:
    holder: ConnKey | OsHolder
    holder_level: str
    overlap: Interval
    certainty: Certainty
    evidence: list[EvRef] = field(default_factory=list)
    limits: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Wait:
    id: str
    waiter: ConnKey
    db_id: str
    resource: str
    level_req: str
    first_fail: Interval
    attempts: list[EvRef] = field(default_factory=list)
    sleeps: list[EvRef] = field(default_factory=list)
    end: Optional[Interval] = None
    outcome: Literal["resolved", "abandoned", "timeout_inferred", "open_at_end"] = "open_at_end"
    intent: Literal["wait", "probe"] = "wait"
    blockers: list[BlockerObs] = field(default_factory=list)
    unexplained: bool = False
    limits: list[str] = field(default_factory=list)

    @property
    def duration_ms(self) -> float:
        if self.end is None:
            return 0.0
        return max(0, self.end.end_ns - self.first_fail.start_ns) / 1_000_000.0


@dataclass(slots=True)
class Edge:
    waiter: ConnKey | OsHolder
    holder: ConnKey | OsHolder
    db_id: str
    resource: str
    kind: Literal["blocked_by", "invalidated_by"]
    interval: Interval
    certainty: Certainty
    evidence: list[EvRef] = field(default_factory=list)


@dataclass(slots=True)
class Confidence:
    level: Literal["high", "medium", "low"]
    score: float
    factors: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Fact:
    text: str
    events: list[EvRef] = field(default_factory=list)


@dataclass(slots=True)
class Inference:
    claim: str
    rule: str
    basis: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Finding:
    id: str
    classification: str
    severity: Literal["info", "warning", "critical"]
    confidence: Confidence
    subjects: dict[str, Any]
    facts: list[Fact]
    inferences: list[Inference]
    sql: Optional[dict[str, Any]] = None
    wait_ms: float = 0.0
    explanation: str = ""
    remediation: list[str] = field(default_factory=list)
    limits: list[str] = field(default_factory=list)


@dataclass(slots=True)
class BlindWindow:
    proc_id: str
    start_ns: int
    end_ns: int
    missing_seqs: int
    reason: str


@dataclass(slots=True)
class IntegrityReport:
    events: int = 0
    dropped: int = 0
    gaps: list[dict[str, Any]] = field(default_factory=list)
    blind_windows: list[BlindWindow] = field(default_factory=list)
    model_divergence: int = 0
    ordering_overlaps: int = 0
    warnings: list[str] = field(default_factory=list)
