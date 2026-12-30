"""Streaming JSONL trace ingestion and validation (EVENT_SCHEMA.md §5, T2-05)."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from lockscope.model import (
    BlindWindow,
    ConnKey,
    DbInfo,
    EvRef,
    Event,
    IntegrityReport,
    LEGAL_SHM_FLAGS,
    ProcessInfo,
    RollbackLevel,
    SCHEMA_VERSION,
)

MAX_LINE_BYTES = 4096

KNOWN_EVENT_TYPES: frozenset[str] = frozenset({
    "proc_start", "proc_end", "drop_report", "recorder_stats", "fork",
    "db_open", "file_open", "file_close", "conn_open", "conn_bind", "conn_tag", "conn_close",
    "lock", "unlock", "chkres", "shm_lock", "shm_map", "shm_unmap", "wal_peek",
    "sleep", "sync", "delete", "pragma", "fcntl_busyhandler", "file_stats",
    "sql_def", "stmt_start", "stmt_end", "txn", "app_error", "app_note",
    "os_snapshot", "os_fcntl", "os_exit", "os_stop", "os_sql",
})

OS_EVENT_TYPES: frozenset[str] = frozenset({
    "os_snapshot", "os_fcntl", "os_exit", "os_stop", "os_sql",
})

VALID_LEVELS: frozenset[str] = frozenset(lvl.name for lvl in RollbackLevel)
VALID_ROLES: frozenset[str] = frozenset({
    "main_db", "wal", "journal", "super_journal", "temp", "other",
})
VALID_CTX: frozenset[str] = frozenset({"E", "S", "M", "N"})
VALID_TXN: frozenset[str] = frozenset({"NONE", "READ", "WRITE", "unk"})
VALID_SRCS: frozenset[str] = frozenset({"sampler", "flusher", "ebpf", "ebpf_proc"})

RECORD_REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {
    "proc_start": ("p", "boot_id", "pid", "start_ticks", "mono_ns", "real_ns", "ver", "sqlite_ver", "base_vfs", "mode"),
    "proc_end": ("p", "reason", "events_emitted", "events_dropped"),
    "drop_report": ("p", "first_seq", "last_seq", "counts"),
    "db_open": ("p", "db_no", "db_id", "path", "dev", "ino"),
    "file_open": ("p", "file_no", "db_no", "role", "flags", "rc"),
    "file_close": ("p", "file_no", "db_no", "role", "rc"),
    "conn_open": ("p", "conn_no", "tid_open"),
    "conn_bind": ("p", "conn_no", "file_no", "db_no", "via"),
    "conn_tag": ("p", "conn_no", "tag"),
    "conn_close": ("p", "conn_no"),
    "lock": ("p", "file_no", "db_no", "conn_no", "lvl_req", "lvl_before", "rc", "ok", "ctx"),
    "unlock": ("p", "file_no", "db_no", "conn_no", "lvl_to", "lvl_before", "rc", "ctx"),
    "chkres": ("p", "file_no", "db_no", "conn_no", "held", "rc"),
    "shm_lock": ("p", "file_no", "db_no", "conn_no", "off", "n", "fl", "rc", "ok", "ctx", "shadow_shared", "shadow_excl"),
    "shm_map": ("p", "file_no", "region", "sz", "extend", "rc"),
    "shm_unmap": ("p", "file_no", "delete", "rc"),
    "wal_peek": ("p", "file_no", "conn_no", "mx_frame", "n_backfill", "read_marks", "i_change", "torn"),
    "sleep": ("p", "us"),
    "sync": ("p", "file_no", "role", "flags", "rc"),
    "delete": ("p", "path", "sync_dir", "rc"),
    "pragma": ("p", "file_no", "conn_no", "name", "rc"),
    "sql_def": ("p", "sql_id", "len", "truncated", "text"),
    "stmt_start": ("p", "conn_no", "stmt_no", "sql_id", "txn", "active_after"),
    "stmt_end": ("p", "conn_no", "stmt_no", "dur_ns", "txn", "active_after"),
    "txn": ("p", "conn_no", "from", "to"),
    "app_error": ("p", "rc"),
    "os_snapshot": ("src", "db_id", "boot_id", "locks"),
    "os_fcntl": ("src", "pid", "tid", "db_id", "file", "cmd", "l_type", "start", "len", "ret"),
}


class IngestError(Exception):
    """Raised when a trace file violates hard schema or structural invariants."""


@dataclass(slots=True)
class TraceBundle:
    """In-memory registries and per-stream events produced by ingest."""

    processes: dict[str, ProcessInfo] = field(default_factory=dict)
    pid_registry: dict[tuple[str, int, int], str] = field(default_factory=dict)
    dbs: dict[str, DbInfo] = field(default_factory=dict)
    db_map: dict[tuple[str, int], str] = field(default_factory=dict)
    file_db: dict[tuple[str, int], str] = field(default_factory=dict)
    file_conn: dict[tuple[str, int], int] = field(default_factory=dict)
    file_conns: dict[tuple[str, int], list[int]] = field(default_factory=dict)
    conn_tags: dict[ConnKey, str] = field(default_factory=dict)
    sql_defs: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    proc_streams: dict[str, list[Event]] = field(default_factory=dict)
    os_events: list[Event] = field(default_factory=list)
    integrity: IntegrityReport = field(default_factory=IntegrityReport)
    orphan_refs: list[EvRef] = field(default_factory=list)
    unknown_types: dict[str, int] = field(default_factory=dict)
    ambiguous_files: dict[tuple[str, int], set[int]] = field(default_factory=dict)
    ambiguous_events: list[EvRef] = field(default_factory=list)
    db_locking_modes: dict[str, str] = field(default_factory=dict)
    wal_exclusive_no_shm_dbs: set[str] = field(default_factory=set)
    trace_v2_replaced_events: list[EvRef] = field(default_factory=list)

    def resolve_db_id(self, proc_id: str, db_no: int = 0, file_no: int = 0) -> Optional[str]:
        if db_no and (proc_id, db_no) in self.db_map:
            return self.db_map[(proc_id, db_no)]
        if file_no and (proc_id, file_no) in self.file_db:
            return self.file_db[(proc_id, file_no)]
        return None

    def resolve_conn_no(self, proc_id: str, conn_no: int = 0, file_no: int = 0) -> int:
        if conn_no:
            return conn_no
        if file_no and (proc_id, file_no) in self.file_conn:
            return self.file_conn[(proc_id, file_no)]
        return 0


def validate_record_fields(rec: dict[str, Any], *, allow_unknown_type: bool = False) -> list[str]:
    """Validate a single decoded JSON record against EVENT_SCHEMA.md rules."""
    errs: list[str] = []
    if not isinstance(rec, dict):
        return ["record must be a JSON object"]

    for req in ("v", "t", "seq", "ts", "te"):
        if req not in rec:
            errs.append(f"missing required field '{req}'")

    if rec.get("v") != SCHEMA_VERSION:
        errs.append(f"unsupported schema version v={rec.get('v')}")

    t = rec.get("t")
    if not isinstance(t, str):
        errs.append(f"invalid event type '{t}'")
        return errs

    if t not in KNOWN_EVENT_TYPES:
        if not allow_unknown_type:
            errs.append(f"unknown event type '{t}'")
        return errs

    seq = rec.get("seq")
    ts = rec.get("ts")
    te = rec.get("te")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        errs.append(f"invalid seq={seq!r}")
    if not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
        errs.append(f"invalid ts={ts!r}")
    if not isinstance(te, int) or isinstance(te, bool) or te < 0:
        errs.append(f"invalid te={te!r}")
    if isinstance(ts, int) and isinstance(te, int) and not isinstance(ts, bool) and not isinstance(te, bool):
        if te < ts:
            errs.append(f"te ({te}) < ts ({ts})")

    if t in OS_EVENT_TYPES:
        src = rec.get("src")
        if src not in VALID_SRCS:
            errs.append(f"invalid src={src!r} for '{t}'")
    else:
        p = rec.get("p")
        if not isinstance(p, str) or not p:
            errs.append(f"missing or empty proc_id 'p' for '{t}'")

    for req in RECORD_REQUIRED_FIELDS.get(t, ()):
        if req not in rec:
            errs.append(f"type '{t}' missing required field '{req}'")

    for lvl_field in ("lvl_req", "lvl_before", "lvl_to"):
        if lvl_field in rec and rec[lvl_field] not in VALID_LEVELS:
            errs.append(f"invalid {lvl_field}={rec[lvl_field]!r}")

    if "role" in rec and rec["role"] is not None and rec["role"] not in VALID_ROLES:
        errs.append(f"invalid role={rec['role']!r}")
    if "ctx" in rec and rec["ctx"] not in VALID_CTX:
        errs.append(f"invalid ctx={rec['ctx']!r}")
    if "txn" in rec and rec["txn"] not in VALID_TXN:
        errs.append(f"invalid txn={rec['txn']!r}")

    if t == "shm_lock":
        fl_raw = rec.get("fl")
        if not isinstance(fl_raw, list) or frozenset(fl_raw) not in LEGAL_SHM_FLAGS:
            errs.append(f"illegal shm_lock flags {fl_raw!r}")
        off = rec.get("off")
        n = rec.get("n")
        if (
            not isinstance(off, int)
            or isinstance(off, bool)
            or not isinstance(n, int)
            or isinstance(n, bool)
            or not (0 <= off < 8 and n >= 1 and off + n <= 8)
        ):
            errs.append(f"illegal shm_lock range off={off!r} n={n!r}")

    return errs


def _iter_jsonl_lines(path: Path) -> Iterator[tuple[int, int, str]]:
    """Stream (line_no, byte_len, stripped_line) from a JSONL file."""
    with path.open("rb") as fh:
        for line_no, raw_line in enumerate(fh, 1):
            stripped = raw_line.rstrip(b"\r\n")
            if not stripped:
                continue
            yield line_no, len(stripped), stripped.decode("utf-8")


def _make_event(rec: dict[str, Any]) -> Event:
    return Event(
        v=int(rec["v"]),
        t=str(rec["t"]),
        seq=int(rec["seq"]),
        ts=int(rec["ts"]),
        te=int(rec["te"]),
        p=str(rec.get("p", "")),
        src=str(rec.get("src", "")),
        tid=int(rec.get("tid", 0)),
        raw=rec,
    )


def validate_trace_file(path: Path | str) -> list[str]:
    """Validate a single JSONL trace file against EVENT_SCHEMA.md §5.

    Returns a list of error strings (empty list means valid).
    """
    p = Path(path)
    errors: list[str] = []
    if not p.exists():
        return [f"file not found: {p}"]

    is_recovered = p.name.endswith(".recovered.jsonl")
    is_os_file = p.name in ("os-sampler.jsonl", "ebpf.jsonl")

    seen_proc_start = False
    expected_proc_id: Optional[str] = None
    seen_seqs: set[int] = set()
    last_tid_ts: dict[int, int] = {}
    first_record = True

    try:
        for line_no, byte_len, text in _iter_jsonl_lines(p):
            if byte_len > MAX_LINE_BYTES:
                errors.append(f"{p.name}:{line_no}: line exceeds {MAX_LINE_BYTES} bytes ({byte_len})")
            try:
                rec = json.loads(text)
            except json.JSONDecodeError as exc:
                errors.append(f"{p.name}:{line_no}: invalid JSON: {exc}")
                continue

            rec_errs = validate_record_fields(rec, allow_unknown_type=True)
            for err in rec_errs:
                errors.append(f"{p.name}:{line_no}: {err}")
            if rec_errs:
                first_record = False
                continue

            t = rec["t"]
            if t not in KNOWN_EVENT_TYPES:
                first_record = False
                continue

            if t in OS_EVENT_TYPES:
                is_os_file = True
                first_record = False
                continue

            proc_id = rec.get("p", "")
            if first_record and not is_recovered and not is_os_file:
                if t != "proc_start":
                    errors.append(f"{p.name}:{line_no}: first record must be 'proc_start', got '{t}'")
            first_record = False

            if t == "proc_start":
                if seen_proc_start:
                    errors.append(f"{p.name}:{line_no}: duplicate 'proc_start'")
                seen_proc_start = True

            if expected_proc_id is None:
                expected_proc_id = proc_id
            elif proc_id != expected_proc_id:
                errors.append(
                    f"{p.name}:{line_no}: inconsistent proc_id '{proc_id}' (expected '{expected_proc_id}')"
                )

            seq = rec["seq"]
            if seq in seen_seqs:
                errors.append(f"{p.name}:{line_no}: duplicate seq {seq} for proc '{proc_id}'")
            else:
                seen_seqs.add(seq)

            tid = rec.get("tid", 0)
            ts = rec["ts"]
            te = rec["te"]
            # Nested calls (e.g. db_open emitted inside xOpen, or txn/stmt_start pairs)
            # may emit an outer call with ts < inner.ts while te stays forward-moving;
            # flag only genuine backward clock jumps (> 1 ms).
            if tid and tid in last_tid_ts and te + 1_000_000 < last_tid_ts[tid]:
                errors.append(
                    f"{p.name}:{line_no}: non-monotone clock jump (te={te} < last={last_tid_ts[tid]}) on tid {tid}"
                )
            if tid and te > last_tid_ts.get(tid, 0):
                last_tid_ts[tid] = te

    except UnicodeDecodeError as exc:
        errors.append(f"{p.name}: UTF-8 decode error: {exc}")

    if not is_os_file and not is_recovered and not seen_proc_start:
        errors.append(f"{p.name}: missing required 'proc_start' record")

    return errors


def _discover_files(paths: Path | str | Iterable[Path | str]) -> tuple[list[Path], list[Path], list[Path]]:
    """Partition input paths into (proc_files, recovered_files, os_files)."""
    if isinstance(paths, (str, Path)):
        raw_paths = [Path(paths)]
    else:
        raw_paths = [Path(p) for p in paths]

    proc_files: list[Path] = []
    recovered_files: list[Path] = []
    os_files: list[Path] = []

    for item in raw_paths:
        if item.is_dir():
            for child in sorted(item.iterdir()):
                if not child.is_file() or child.suffix != ".jsonl":
                    continue
                name = child.name
                if name == "ground_truth.jsonl":
                    continue
                if name.endswith(".recovered.jsonl"):
                    recovered_files.append(child)
                elif name in ("os-sampler.jsonl", "ebpf.jsonl"):
                    os_files.append(child)
                elif name.startswith("proc-"):
                    proc_files.append(child)
                else:
                    proc_files.append(child)
        elif item.is_file():
            name = item.name
            if name.endswith(".recovered.jsonl"):
                recovered_files.append(item)
            elif name in ("os-sampler.jsonl", "ebpf.jsonl"):
                os_files.append(item)
            else:
                proc_files.append(item)
        else:
            raise IngestError(f"path does not exist: {item}")

    return sorted(proc_files), sorted(recovered_files), sorted(os_files)


def _ingest_proc_file(
    path: Path,
    bundle: TraceBundle,
    *,
    is_recovered: bool,
    seen_seqs_by_proc: dict[str, set[int]],
    strict: bool,
) -> None:
    expected_proc_id: Optional[str] = None
    seen_proc_start = False
    first_record = True

    for line_no, byte_len, text in _iter_jsonl_lines(path):
        if byte_len > MAX_LINE_BYTES:
            msg = f"{path.name}:{line_no}: line exceeds {MAX_LINE_BYTES} bytes ({byte_len})"
            if strict:
                raise IngestError(msg)
            bundle.integrity.warnings.append(msg)

        try:
            rec = json.loads(text)
        except json.JSONDecodeError as exc:
            raise IngestError(f"{path.name}:{line_no}: invalid JSON: {exc}") from exc

        t = rec.get("t")
        if isinstance(t, str) and t not in KNOWN_EVENT_TYPES:
            bundle.unknown_types[t] = bundle.unknown_types.get(t, 0) + 1
            first_record = False
            continue

        errs = validate_record_fields(rec, allow_unknown_type=True)
        if errs:
            raise IngestError(f"{path.name}:{line_no}: {'; '.join(errs)}")

        if t in OS_EVENT_TYPES:
            bundle.os_events.append(_make_event(rec))
            bundle.integrity.events += 1
            first_record = False
            continue

        proc_id = str(rec["p"])
        if first_record and not is_recovered:
            if t != "proc_start":
                raise IngestError(f"{path.name}:{line_no}: first record must be 'proc_start', got '{t}'")
        first_record = False

        if expected_proc_id is None:
            expected_proc_id = proc_id
        elif proc_id != expected_proc_id:
            raise IngestError(
                f"{path.name}:{line_no}: inconsistent proc_id '{proc_id}' (expected '{expected_proc_id}')"
            )

        if t == "proc_start":
            if seen_proc_start:
                raise IngestError(f"{path.name}:{line_no}: duplicate 'proc_start'")
            seen_proc_start = True

        seq = int(rec["seq"])
        proc_seqs = seen_seqs_by_proc.setdefault(proc_id, set())
        if seq in proc_seqs:
            if is_recovered:
                # Recovered rings may contain cells that were already flushed before crash.
                continue
            raise IngestError(f"{path.name}:{line_no}: duplicate seq {seq} for proc '{proc_id}'")
        proc_seqs.add(seq)

        ev = _make_event(rec)
        if is_recovered and "recovered" not in ev.raw:
            ev.raw["recovered"] = True
        bundle.proc_streams.setdefault(proc_id, []).append(ev)
        bundle.integrity.events += 1

    if not is_recovered and expected_proc_id is not None and not seen_proc_start:
        raise IngestError(f"{path.name}: missing required 'proc_start' record")


def _ingest_os_file(path: Path, bundle: TraceBundle) -> None:
    for line_no, byte_len, text in _iter_jsonl_lines(path):
        if byte_len > MAX_LINE_BYTES:
            bundle.integrity.warnings.append(
                f"{path.name}:{line_no}: line exceeds {MAX_LINE_BYTES} bytes ({byte_len})"
            )
        try:
            rec = json.loads(text)
        except json.JSONDecodeError as exc:
            raise IngestError(f"{path.name}:{line_no}: invalid JSON: {exc}") from exc

        t = rec.get("t")
        if isinstance(t, str) and t not in KNOWN_EVENT_TYPES:
            bundle.unknown_types[t] = bundle.unknown_types.get(t, 0) + 1
            continue

        errs = validate_record_fields(rec, allow_unknown_type=True)
        if errs:
            raise IngestError(f"{path.name}:{line_no}: {'; '.join(errs)}")
        bundle.os_events.append(_make_event(rec))
        bundle.integrity.events += 1


def _finalize_process_stream(proc_id: str, events: list[Event], bundle: TraceBundle) -> None:
    """Sort events by seq, build registries, check orphan refs, and compute blind windows."""
    events.sort(key=lambda e: e.seq)

    opened_files: set[int] = set()
    opened_conns: set[int] = set()
    has_recovered = False
    saw_proc_end = False
    drop_reported_ranges: list[tuple[int, int]] = []

    prev_ev: Optional[Event] = None
    for ev in events:
        t = ev.t
        raw = ev.raw
        if raw.get("recovered"):
            has_recovered = True

        # Detect seq gaps
        if prev_ev is not None and ev.seq > prev_ev.seq + 1:
            missing = ev.seq - prev_ev.seq - 1
            start_ns = min(prev_ev.te, ev.ts)
            end_ns = max(prev_ev.te, ev.ts)
            bundle.integrity.gaps.append({
                "proc_id": proc_id,
                "after_seq": prev_ev.seq,
                "before_seq": ev.seq,
                "missing_seqs": missing,
                "start_ns": start_ns,
                "end_ns": end_ns,
            })
            bundle.integrity.blind_windows.append(
                BlindWindow(
                    proc_id=proc_id,
                    start_ns=start_ns,
                    end_ns=end_ns,
                    missing_seqs=missing,
                    reason="seq_gap",
                )
            )
        prev_ev = ev

        # Process metadata and registries
        if t == "proc_start":
            pinfo = ProcessInfo(
                proc_id=proc_id,
                boot_id=str(raw["boot_id"]),
                pid=int(raw["pid"]),
                start_ticks=int(raw["start_ticks"]),
                exe=str(raw.get("exe", "")),
                argv0=str(raw.get("argv0", "")),
                pidns=str(raw.get("pidns", "")),
                mono_ns=int(raw.get("mono_ns", ev.ts)),
                real_ns=int(raw.get("real_ns", 0)),
                sqlite_ver=str(raw.get("sqlite_ver", "")),
                base_vfs=str(raw.get("base_vfs", "")),
                mode=str(raw.get("mode", "record")),
                features=list(raw.get("features", [])),
                notes=list(raw.get("notes", [])),
                instrumented=True,
            )
            bundle.processes[proc_id] = pinfo
            bundle.pid_registry[(pinfo.boot_id, pinfo.pid, pinfo.start_ticks)] = proc_id

        elif t == "proc_end":
            saw_proc_end = True
            pinfo = bundle.processes.get(proc_id)
            if pinfo is not None:
                pinfo.ended = "clean"
                pinfo.events_emitted = int(raw.get("events_emitted", len(events)))
                dropped = int(raw.get("events_dropped", 0))
                if dropped > pinfo.events_dropped:
                    pinfo.events_dropped = dropped

        elif t == "drop_report":
            counts = raw.get("counts", {})
            total_drop = sum(int(v) for v in counts.values() if isinstance(v, int))
            bundle.integrity.dropped += total_drop
            pinfo = bundle.processes.get(proc_id)
            if pinfo is not None:
                pinfo.events_dropped += total_drop
            f_seq = int(raw.get("first_seq", 0))
            l_seq = int(raw.get("last_seq", 0))
            drop_reported_ranges.append((f_seq, l_seq))
            since_ns = int(raw.get("since_ns", ev.ts))
            if total_drop > 0:
                bundle.integrity.blind_windows.append(
                    BlindWindow(
                        proc_id=proc_id,
                        start_ns=min(since_ns, ev.ts),
                        end_ns=max(since_ns, ev.te),
                        missing_seqs=max(total_drop, max(0, l_seq - f_seq + 1)),
                        reason="drop_report",
                    )
                )

        elif t == "db_open":
            db_no = int(raw["db_no"])
            db_id = str(raw["db_id"])
            bundle.db_map[(proc_id, db_no)] = db_id
            if db_id not in bundle.dbs:
                bundle.dbs[db_id] = DbInfo(
                    db_id=db_id,
                    path=str(raw.get("path", "")),
                    dev=int(raw.get("dev", 0)),
                    ino=int(raw.get("ino", 0)),
                    journal_mode=str(raw.get("journal_mode_hint", "unknown")),
                )

        elif t == "file_open":
            file_no = int(raw["file_no"])
            db_no = int(raw["db_no"])
            opened_files.add(file_no)
            db_id = bundle.db_map.get((proc_id, db_no))
            if db_id is not None:
                bundle.file_db[(proc_id, file_no)] = db_id

        elif t == "conn_open":
            conn_no = int(raw["conn_no"])
            opened_conns.add(conn_no)

        elif t == "conn_bind":
            conn_no = int(raw["conn_no"])
            file_no = int(raw["file_no"])
            db_no = int(raw["db_no"])
            bundle.file_conn[(proc_id, file_no)] = conn_no
            conns_list = bundle.file_conns.setdefault((proc_id, file_no), [])
            if conn_no not in conns_list:
                conns_list.append(conn_no)
            db_id = bundle.db_map.get((proc_id, db_no))
            if db_id is not None:
                bundle.file_db[(proc_id, file_no)] = db_id
            if raw.get("shared_cache") or (proc_id, file_no) in bundle.ambiguous_files:
                amb = bundle.ambiguous_files.setdefault((proc_id, file_no), set())
                amb.update(conns_list)

        elif t in ("lock", "unlock", "shm_lock", "chkres"):
            if raw.get("conn_ambiguous"):
                bundle.ambiguous_events.append(ev.ref)
                file_no = int(raw.get("file_no", 0))
                conn_no = int(raw.get("conn_no", 0))
                if file_no:
                    amb = bundle.ambiguous_files.setdefault((proc_id, file_no), set())
                    amb.update(bundle.file_conns.get((proc_id, file_no), ()))
                    if conn_no > 0:
                        amb.add(conn_no)

        elif t == "conn_tag":
            conn_no = int(raw["conn_no"])
            bundle.conn_tags[(proc_id, conn_no)] = str(raw["tag"])

        elif t == "sql_def":
            sql_id = str(raw["sql_id"])
            bundle.sql_defs[(proc_id, sql_id)] = {
                "text": str(raw.get("text", "")),
                "len": int(raw.get("len", 0)),
                "truncated": bool(raw.get("truncated", False)),
            }

        elif t == "pragma":
            raw_name = str(raw.get("name", "")).strip().lower()
            arg = str(raw.get("arg", "")).strip().lower()
            if "=" in raw_name and not arg:
                name, arg = (part.strip() for part in raw_name.split("=", 1))
            else:
                name = raw_name
            file_no = int(raw.get("file_no", 0))
            db_no = int(raw.get("db_no", 0))
            db_id = bundle.resolve_db_id(proc_id, db_no=db_no, file_no=file_no)
            if db_id and arg:
                if name == "journal_mode" and db_id in bundle.dbs:
                    bundle.dbs[db_id].journal_mode = arg
                elif name == "locking_mode":
                    bundle.db_locking_modes[db_id] = arg

        elif t == "app_note":
            note_text = str(raw.get("text", raw.get("note", raw.get("msg", ""))))
            if "trace_v2_replaced_suspected" in note_text:
                bundle.trace_v2_replaced_events.append(ev.ref)

        # Orphan reference check (EVENT_SCHEMA.md §5 rule 4)
        orphan = False
        if t not in ("file_open", "proc_start", "proc_end", "drop_report", "recorder_stats", "db_open"):
            f_no = raw.get("file_no")
            if isinstance(f_no, int) and f_no > 0 and f_no not in opened_files:
                orphan = True
        if t not in ("conn_open", "proc_start", "proc_end", "drop_report", "recorder_stats", "db_open"):
            c_no = raw.get("conn_no")
            if isinstance(c_no, int) and c_no > 0 and c_no not in opened_conns:
                orphan = True
        if orphan:
            raw["_orphan_ref"] = True
            bundle.orphan_refs.append(ev.ref)

    pinfo = bundle.processes.get(proc_id)
    if pinfo is not None:
        if not saw_proc_end:
            pinfo.ended = "recovered" if has_recovered else "crashed"
        if pinfo.events_emitted == 0:
            pinfo.events_emitted = len(events)
        # If drops were reported only via seq gaps (no drop_report), account for them
        gap_missing = sum(g["missing_seqs"] for g in bundle.integrity.gaps if g["proc_id"] == proc_id)
        if gap_missing > 0 and not drop_reported_ranges:
            bundle.integrity.dropped += gap_missing
            if pinfo.events_dropped < gap_missing:
                pinfo.events_dropped = gap_missing


def ingest_traces(
    paths: Path | str | Iterable[Path | str],
    *,
    strict: bool = False,
) -> TraceBundle:
    """Ingest a run directory or one/more JSONL trace files into a TraceBundle."""
    proc_files, recovered_files, os_files = _discover_files(paths)
    bundle = TraceBundle()
    seen_seqs_by_proc: dict[str, set[int]] = {}

    for p in proc_files:
        _ingest_proc_file(p, bundle, is_recovered=False, seen_seqs_by_proc=seen_seqs_by_proc, strict=strict)

    for p in recovered_files:
        _ingest_proc_file(p, bundle, is_recovered=True, seen_seqs_by_proc=seen_seqs_by_proc, strict=strict)

    for p in os_files:
        _ingest_os_file(p, bundle)

    for proc_id, events in sorted(bundle.proc_streams.items()):
        _finalize_process_stream(proc_id, events, bundle)

    # Post-ingest degraded observability checks
    for db_id, dinfo in sorted(bundle.dbs.items()):
        if dinfo.journal_mode.lower() == "wal" and bundle.db_locking_modes.get(db_id, "").lower() == "exclusive":
            bundle.wal_exclusive_no_shm_dbs.add(db_id)

    if bundle.ambiguous_files:
        bundle.integrity.warnings.append(
            f"shared_cache_conn_ambiguous: {len(bundle.ambiguous_files)} file handle(s) shared across connections"
        )
    if bundle.wal_exclusive_no_shm_dbs:
        bundle.integrity.warnings.append(
            f"wal_exclusive_no_shm: WAL mode with locking_mode=EXCLUSIVE on {', '.join(sorted(bundle.wal_exclusive_no_shm_dbs))}"
        )
    if bundle.trace_v2_replaced_events:
        bundle.integrity.warnings.append(
            f"trace_v2_replaced_suspected: SQL attribution may be incomplete ({len(bundle.trace_v2_replaced_events)} notice(s))"
        )

    bundle.os_events.sort(key=lambda e: (e.t_eff, e.src, e.seq))
    return bundle
