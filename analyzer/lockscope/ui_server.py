"""Localhost-only stdlib HTTP server for the LockScope Browser Web UI."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
from typing import Any, Optional
import urllib.parse
import webbrowser

from lockscope import __version__
from lockscope.classify import AnalysisReport, analyze_run
from lockscope.graph import node_key_str
from lockscope.model import ConnKey, OsHolder, RollbackLevel, WalSlot
from lockscope.report import build_observability_summary, report_to_dict

STATIC_DIR = Path(__file__).resolve().parent / "ui_static"
ALLOWED_STATIC_FILES: dict[str, str] = {
    "app.js": "application/javascript; charset=utf-8",
    "styles.css": "text/css; charset=utf-8",
}

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _build_timeline(report: AnalysisReport) -> dict[str, Any]:
    """Pre-compute Gantt timeline spans (holds, waits, stmts, invalidations) from analyzer output."""
    events = report.merged.events
    trace = report.trace

    if events:
        t_min_ns = min(ev.ts for ev in events)
        t_max_ns = max(ev.te for ev in events)
    else:
        t_min_ns = 0
        t_max_ns = 0

    holds: list[dict[str, Any]] = []
    stmts: list[dict[str, Any]] = []

    # Active rollback holds: (conn_key, db_id) -> dict
    active_rb: dict[tuple[ConnKey, str], dict[str, Any]] = {}
    # Active WAL slot holds: (conn_key, db_id, slot, mode) -> dict
    active_wal: dict[tuple[ConnKey, str, int, str], dict[str, Any]] = {}
    # Active statements: (conn_key, stmt_no) -> dict
    active_stmts: dict[tuple[ConnKey, int], dict[str, Any]] = {}
    # Latest SQL per connection for enriching hold tooltips
    latest_sql: dict[ConnKey, str] = {}

    conn_seen: set[ConnKey] = set(trace.conn_tags.keys())
    conn_dbs: dict[ConnKey, set[str]] = {}
    hold_counter = 0

    def _conn_meta(ck: ConnKey) -> tuple[int, str]:
        pinfo = trace.processes.get(ck[0])
        return (pinfo.pid if pinfo else 0), trace.conn_tags.get(ck, "")

    def _close_rb_hold(key: tuple[ConnKey, str], end_ns: int, end_ref: str) -> None:
        nonlocal hold_counter
        item = active_rb.pop(key, None)
        if item is None:
            return
        hold_counter += 1
        dur_ns = max(0, end_ns - item["start_ns"])
        holds.append({
            "id": f"H{hold_counter}",
            "conn_key": node_key_str(item["conn"]),
            "proc_id": item["conn"][0],
            "conn_no": item["conn"][1],
            "pid": item["pid"],
            "tag": item["tag"],
            "db_id": item["db_id"],
            "resource": "DB",
            "level": item["level"],
            "start_ns": item["start_ns"],
            "end_ns": max(item["start_ns"], end_ns),
            "duration_ms": round(dur_ns / 1_000_000.0, 3),
            "start_ref": item["start_ref"],
            "end_ref": end_ref,
            "sql": item["sql"],
        })

    def _close_wal_hold(key: tuple[ConnKey, str, int, str], end_ns: int, end_ref: str) -> None:
        nonlocal hold_counter
        item = active_wal.pop(key, None)
        if item is None:
            return
        hold_counter += 1
        dur_ns = max(0, end_ns - item["start_ns"])
        holds.append({
            "id": f"H{hold_counter}",
            "conn_key": node_key_str(item["conn"]),
            "proc_id": item["conn"][0],
            "conn_no": item["conn"][1],
            "pid": item["pid"],
            "tag": item["tag"],
            "db_id": item["db_id"],
            "resource": item["resource"],
            "level": item["level"],
            "start_ns": item["start_ns"],
            "end_ns": max(item["start_ns"], end_ns),
            "duration_ms": round(dur_ns / 1_000_000.0, 3),
            "start_ref": item["start_ref"],
            "end_ref": end_ref,
            "sql": item["sql"],
        })

    def _close_all_for_conn(ck: ConnKey, end_ns: int, end_ref: str) -> None:
        for k in [k for k in active_rb if k[0] == ck]:
            _close_rb_hold(k, end_ns, end_ref)
        for k in [k for k in active_wal if k[0] == ck]:
            _close_wal_hold(k, end_ns, end_ref)

    for ev in events:
        if not ev.p:
            continue
        raw = ev.raw
        file_no = int(raw.get("file_no", 0))
        db_no = int(raw.get("db_no", 0))
        conn_no = trace.resolve_conn_no(ev.p, int(raw.get("conn_no", 0)), file_no)
        db_id = trace.resolve_db_id(ev.p, db_no, file_no) or ""

        if conn_no > 0:
            ck: ConnKey = (ev.p, conn_no)
            conn_seen.add(ck)
            if db_id:
                conn_dbs.setdefault(ck, set()).add(db_id)
        else:
            ck = (ev.p, 0)

        if ev.t == "stmt_start" and conn_no > 0:
            stmt_no = int(raw.get("stmt_no", 0))
            sql_id = str(raw.get("sql_id", ""))
            sql_text = trace.sql_defs.get((ev.p, sql_id), {}).get("text", "")
            if sql_text:
                latest_sql[ck] = sql_text
            active_stmts[(ck, stmt_no)] = {
                "conn": ck,
                "stmt_no": stmt_no,
                "sql_id": sql_id,
                "sql_text": sql_text,
                "start_ns": ev.ts,
                "start_ref": ev.ref,
            }
        elif ev.t == "stmt_end" and conn_no > 0:
            stmt_no = int(raw.get("stmt_no", 0))
            st = active_stmts.pop((ck, stmt_no), None)
            if st is not None:
                dur_ns = max(0, ev.te - st["start_ns"])
                stmts.append({
                    "conn_key": node_key_str(ck),
                    "proc_id": ck[0],
                    "conn_no": ck[1],
                    "stmt_no": stmt_no,
                    "sql_id": st["sql_id"],
                    "sql_text": st["sql_text"],
                    "start_ns": st["start_ns"],
                    "end_ns": max(st["start_ns"], ev.te),
                    "duration_ms": round(dur_ns / 1_000_000.0, 3),
                    "start_ref": st["start_ref"],
                    "end_ref": ev.ref,
                })
        elif ev.t == "lock" and conn_no > 0 and db_id and raw.get("ok"):
            lvl_req = str(raw.get("lvl_req", "NONE")).upper()
            if lvl_req != "NONE":
                cur = active_rb.get((ck, db_id))
                if cur is not None and cur["level"] != lvl_req:
                    _close_rb_hold((ck, db_id), ev.ts, ev.ref)
                if (ck, db_id) not in active_rb:
                    pid, tag = _conn_meta(ck)
                    active_rb[(ck, db_id)] = {
                        "conn": ck,
                        "pid": pid,
                        "tag": tag,
                        "db_id": db_id,
                        "level": lvl_req,
                        "start_ns": ev.te,
                        "start_ref": ev.ref,
                        "sql": latest_sql.get(ck, ""),
                    }
        elif ev.t == "unlock" and conn_no > 0 and db_id:
            lvl_to = str(raw.get("lvl_to", "NONE")).upper()
            cur = active_rb.get((ck, db_id))
            if cur is not None and cur["level"] != lvl_to:
                _close_rb_hold((ck, db_id), ev.ts, ev.ref)
                if lvl_to != "NONE":
                    pid, tag = _conn_meta(ck)
                    active_rb[(ck, db_id)] = {
                        "conn": ck,
                        "pid": pid,
                        "tag": tag,
                        "db_id": db_id,
                        "level": lvl_to,
                        "start_ns": ev.te,
                        "start_ref": ev.ref,
                        "sql": latest_sql.get(ck, ""),
                    }
        elif ev.t == "shm_lock" and conn_no > 0 and db_id and raw.get("ok"):
            fl = set(raw.get("fl", ()))
            off = int(raw.get("off", 0))
            n = int(raw.get("n", 1))
            mode = "EXCLUSIVE" if "EXCLUSIVE" in fl else "SHARED"
            if "LOCK" in fl:
                pid, tag = _conn_meta(ck)
                for slot in range(off, off + n):
                    skey = (ck, db_id, slot, mode)
                    if skey not in active_wal:
                        slot_name = WalSlot.slot_name(slot)
                        active_wal[skey] = {
                            "conn": ck,
                            "pid": pid,
                            "tag": tag,
                            "db_id": db_id,
                            "resource": f"WAL:{slot_name}",
                            "level": f"{slot_name}:{mode}",
                            "start_ns": ev.te,
                            "start_ref": ev.ref,
                            "sql": latest_sql.get(ck, ""),
                        }
            elif "UNLOCK" in fl:
                for slot in range(off, off + n):
                    _close_wal_hold((ck, db_id, slot, mode), ev.ts, ev.ref)
        elif ev.t in ("file_close", "conn_close") and conn_no > 0:
            _close_all_for_conn(ck, ev.ts, ev.ref)
        elif ev.t == "proc_end":
            for k in [k for k in active_rb if k[0][0] == ev.p]:
                _close_rb_hold(k, ev.ts, ev.ref)
            for k in [k for k in active_wal if k[0][0] == ev.p]:
                _close_wal_hold(k, ev.ts, ev.ref)

    # Close any spans still open at trace end
    for k in list(active_rb.keys()):
        _close_rb_hold(k, t_max_ns, "trace_end")
    for k in list(active_wal.keys()):
        _close_wal_hold(k, t_max_ns, "trace_end")
    for st in active_stmts.values():
        ck = st["conn"]
        dur_ns = max(0, t_max_ns - st["start_ns"])
        stmts.append({
            "conn_key": node_key_str(ck),
            "proc_id": ck[0],
            "conn_no": ck[1],
            "stmt_no": st["stmt_no"],
            "sql_id": st["sql_id"],
            "sql_text": st["sql_text"],
            "start_ns": st["start_ns"],
            "end_ns": max(st["start_ns"], t_max_ns),
            "duration_ms": round(dur_ns / 1_000_000.0, 3),
            "start_ref": st["start_ref"],
            "end_ref": "trace_end",
        })

    waits_out: list[dict[str, Any]] = []
    wait_counts: dict[str, int] = {}
    wait_totals: dict[str, float] = {}
    for w in report.replay.waits:
        ck = w.waiter
        conn_seen.add(ck)
        if w.db_id:
            conn_dbs.setdefault(ck, set()).add(w.db_id)
        ck_str = node_key_str(ck)
        if w.intent != "probe":
            wait_counts[ck_str] = wait_counts.get(ck_str, 0) + 1
            wait_totals[ck_str] = wait_totals.get(ck_str, 0.0) + w.duration_ms
        pid, tag = _conn_meta(ck)
        end_ns = w.end.end_ns if w.end else w.first_fail.end_ns
        waits_out.append({
            "id": w.id,
            "conn_key": ck_str,
            "proc_id": ck[0],
            "conn_no": ck[1],
            "pid": pid,
            "tag": tag,
            "db_id": w.db_id,
            "resource": w.resource,
            "level_req": w.level_req,
            "start_ns": w.first_fail.start_ns,
            "end_ns": max(w.first_fail.start_ns, end_ns),
            "duration_ms": round(w.duration_ms, 3),
            "outcome": w.outcome,
            "intent": w.intent,
            "unexplained": w.unexplained,
            "attempts": list(w.attempts),
            "blockers": [
                {
                    "key": node_key_str(b.holder),
                    "level": b.holder_level,
                    "certainty": b.certainty,
                    "evidence": list(b.evidence),
                }
                for b in w.blockers
            ],
            "sql": latest_sql.get(ck, ""),
        })

    invalidations_out = [
        {
            "waiter": node_key_str(e.waiter),
            "holder": node_key_str(e.holder),
            "db_id": e.db_id,
            "resource": e.resource,
            "start_ns": e.interval.start_ns,
            "end_ns": e.interval.end_ns,
            "certainty": e.certainty,
            "evidence": list(e.evidence),
        }
        for e in report.graph.edges
        if e.kind == "invalidated_by"
    ]

    # Build ambiguous connection set
    ambiguous_conn_keys: set[ConnKey] = set()
    for (proc_id, _file_no), cset in trace.ambiguous_files.items():
        for cno in cset:
            ambiguous_conn_keys.add((proc_id, cno))

    hold_counts: dict[str, int] = {}
    for h in holds:
        hold_counts[h["conn_key"]] = hold_counts.get(h["conn_key"], 0) + 1

    connections_out: list[dict[str, Any]] = []
    for ck in sorted(conn_seen):
        ck_str = node_key_str(ck)
        pid, tag = _conn_meta(ck)
        connections_out.append({
            "key": ck_str,
            "proc_id": ck[0],
            "conn_no": ck[1],
            "pid": pid,
            "tag": tag,
            "db_ids": sorted(conn_dbs.get(ck, set())),
            "ambiguous": ck in ambiguous_conn_keys,
            "hold_count": hold_counts.get(ck_str, 0),
            "wait_count": wait_counts.get(ck_str, 0),
            "total_wait_ms": round(wait_totals.get(ck_str, 0.0), 3),
        })

    holds.sort(key=lambda h: (h["start_ns"], h["conn_key"]))
    waits_out.sort(key=lambda w: (w["start_ns"], w["conn_key"]))
    stmts.sort(key=lambda s: (s["start_ns"], s["conn_key"]))

    return {
        "t_min_ns": t_min_ns,
        "t_max_ns": t_max_ns,
        "holds": holds,
        "waits": waits_out,
        "stmts": stmts,
        "invalidations": invalidations_out,
        "connections": connections_out,
    }


def _summarize_event(ev_t: str, raw: dict[str, Any]) -> str:
    if ev_t == "lock":
        return f"{raw.get('lvl_before', '')}->{raw.get('lvl_req', '')} rc={raw.get('rc', 0)} ok={raw.get('ok')}"
    if ev_t == "unlock":
        return f"{raw.get('lvl_before', '')}->{raw.get('lvl_to', '')} rc={raw.get('rc', 0)}"
    if ev_t == "shm_lock":
        return f"off={raw.get('off')} n={raw.get('n')} {raw.get('fl')} ok={raw.get('ok')}"
    if ev_t == "sleep":
        return f"{raw.get('us', 0)} us"
    if ev_t == "sql_def":
        return str(raw.get("text", ""))[:120]
    if ev_t in ("stmt_start", "stmt_end"):
        return f"stmt#{raw.get('stmt_no', 0)} sql={raw.get('sql_id', '')} txn={raw.get('txn', '')}"
    if ev_t == "pragma":
        return f"{raw.get('name', '')}={raw.get('arg', '')}"
    if ev_t == "app_note":
        return str(raw.get("text", raw.get("note", "")))[:120]
    if ev_t == "app_error":
        return f"rc={raw.get('rc')} {raw.get('msg', '')}"[:120]
    return ""


class _UiState:
    """Thread-safe holder for the analyzed report and cached API payloads."""

    def __init__(self, trace_dir: Path) -> None:
        self.trace_dir = trace_dir
        self._lock = threading.Lock()
        self._report: Optional[AnalysisReport] = None
        self._payload: Optional[dict[str, Any]] = None
        self.reload()

    def reload(self) -> dict[str, Any]:
        rep = analyze_run(self.trace_dir)
        payload = {
            "report": report_to_dict(rep),
            "timeline": _build_timeline(rep),
            "observability": build_observability_summary(rep),
        }
        with self._lock:
            self._report = rep
            self._payload = payload
        return payload

    def get_payload(self, *, force_reload: bool = False) -> dict[str, Any]:
        if force_reload:
            return self.reload()
        with self._lock:
            if self._payload is not None:
                return self._payload
        return self.reload()

    def query_events(
        self,
        *,
        limit: int = 200,
        offset: int = 0,
        conn: str = "",
        ev_type: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            rep = self._report
        if rep is None:
            return {"total": 0, "limit": limit, "offset": offset, "events": []}

        limit = max(1, min(1000, limit))
        offset = max(0, offset)
        conn_q = conn.strip().lower()
        type_q = ev_type.strip().lower()

        trace = rep.trace
        matched: list[dict[str, Any]] = []
        for ev in rep.merged.events:
            if type_q and ev.t.lower() != type_q:
                continue
            file_no = int(ev.raw.get("file_no", 0))
            db_no = int(ev.raw.get("db_no", 0))
            conn_no = trace.resolve_conn_no(ev.p, int(ev.raw.get("conn_no", 0)), file_no) if ev.p else 0
            conn_key = f"{ev.p}#{conn_no}" if ev.p and conn_no else (ev.p or ev.src)
            if conn_q and conn_q not in conn_key.lower():
                tag = trace.conn_tags.get((ev.p, conn_no), "").lower() if ev.p and conn_no else ""
                if conn_q not in tag:
                    continue
            db_id = trace.resolve_db_id(ev.p, db_no, file_no) if ev.p else str(ev.raw.get("db_id", ""))
            matched.append({
                "ref": ev.ref,
                "seq": ev.seq,
                "t": ev.t,
                "ts": ev.ts,
                "te": ev.te,
                "p": ev.p,
                "src": ev.src,
                "tid": ev.tid,
                "conn_key": conn_key,
                "conn_no": conn_no,
                "db_id": db_id or "",
                "summary": _summarize_event(ev.t, ev.raw),
                "raw": ev.raw,
            })

        total = len(matched)
        page = matched[offset : offset + limit]
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "events": page,
        }


class LockScopeHttpServer(ThreadingHTTPServer):
    """ThreadingHTTPServer strictly bound to 127.0.0.1 with attached LockScope state."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler], state: _UiState) -> None:
        host, port = server_address
        if host != "127.0.0.1":
            raise ValueError(f"LockScope UI server must bind strictly to 127.0.0.1, refusing {host!r}")
        self.ui_state = state
        super().__init__((host, port), handler_cls)


class _UiRequestHandler(BaseHTTPRequestHandler):
    server: LockScopeHttpServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Keep stdout/stderr quiet during unit tests and CLI runs
        return

    def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        for hdr, val in SECURITY_HEADERS.items():
            self.send_header(hdr, val)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _send_not_found(self) -> None:
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def _validate_host_and_origin(self) -> bool:
        """Block DNS rebinding and cross-origin requests to the localhost UI server."""
        port = self.server.server_address[1]
        allowed_hosts = {
            f"127.0.0.1:{port}",
            "127.0.0.1",
            f"localhost:{port}",
            "localhost",
        }
        host_hdr = (self.headers.get("Host") or "").strip().lower()
        if host_hdr and host_hdr not in allowed_hosts:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid_host"})
            return False

        origin_hdr = (self.headers.get("Origin") or "").strip().lower()
        if origin_hdr:
            allowed_origins = {
                f"http://127.0.0.1:{port}",
                f"http://localhost:{port}",
            }
            if origin_hdr not in allowed_origins:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid_origin"})
                return False
        return True

    def do_GET(self) -> None:  # noqa: N802
        if not self._validate_host_and_origin():
            return
        parsed = urllib.parse.urlsplit(self.path)
        raw_path = parsed.path

        if raw_path == "/":
            index_path = STATIC_DIR / "index.html"
            if not index_path.is_file():
                self._send_not_found()
                return
            self._send_bytes(HTTPStatus.OK, index_path.read_bytes(), "text/html; charset=utf-8")
            return

        if raw_path.startswith("/static/"):
            # Strict allowlist against raw path segment (rejects any "..", "/", or unknown file)
            filename = raw_path[len("/static/"):]
            if filename not in ALLOWED_STATIC_FILES:
                self._send_not_found()
                return
            file_path = STATIC_DIR / filename
            if not file_path.is_file():
                self._send_not_found()
                return
            self._send_bytes(HTTPStatus.OK, file_path.read_bytes(), ALLOWED_STATIC_FILES[filename])
            return

        if raw_path == "/api/health":
            disp = getattr(self.server.ui_state, "display_trace_dir", str(self.server.ui_state.trace_dir))
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "version": __version__,
                    "trace_dir": disp,
                    "platform": sys.platform,
                },
            )
            return

        if raw_path == "/api/report":
            qs = urllib.parse.parse_qs(parsed.query)
            force_reload = qs.get("reload", ["0"])[0] in ("1", "true", "yes")
            payload = self.server.ui_state.get_payload(force_reload=force_reload)
            self._send_json(HTTPStatus.OK, payload)
            return

        if raw_path == "/api/events":
            qs = urllib.parse.parse_qs(parsed.query)
            try:
                limit = int(qs.get("limit", ["200"])[0])
                offset = int(qs.get("offset", ["0"])[0])
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid limit or offset"})
                return
            conn = qs.get("conn", [""])[0]
            ev_type = qs.get("type", [""])[0]
            result = self.server.ui_state.query_events(
                limit=limit,
                offset=offset,
                conn=conn,
                ev_type=ev_type,
            )
            self._send_json(HTTPStatus.OK, result)
            return

        self._send_not_found()


def _resolve_trace_path(trace_dir: Path) -> Path:
    """If trace_dir has no direct .jsonl files but contains a traces/ subdir with .jsonl files, use it."""
    if trace_dir.is_dir():
        has_direct_jsonl = any(
            c.is_file() and c.suffix == ".jsonl" and c.name != "ground_truth.jsonl"
            for c in trace_dir.iterdir()
        )
        if not has_direct_jsonl:
            sub = trace_dir / "traces"
            if sub.is_dir() and any(c.is_file() and c.suffix == ".jsonl" for c in sub.iterdir()):
                return sub
    return trace_dir


def create_server(trace_dir: Path | str, port: int = 0) -> LockScopeHttpServer:
    """Create a localhost-only LockScope UI server bound strictly to 127.0.0.1."""
    tpath = Path(trace_dir).resolve()
    if not tpath.exists():
        raise FileNotFoundError(f"trace path not found: {tpath}")
    resolved = _resolve_trace_path(tpath)
    state = _UiState(resolved)
    try:
        disp = str(tpath.relative_to(Path.cwd().resolve()))
    except ValueError:
        disp = tpath.name
    state.display_trace_dir = disp  # type: ignore[attr-defined]
    return LockScopeHttpServer(("127.0.0.1", int(port)), _UiRequestHandler, state)


def serve_ui(trace_dir: Path | str, port: int = 8765, open_browser: bool = True) -> int:
    """Start the LockScope Web UI server and block until Ctrl-C."""
    srv = create_server(trace_dir, port=port)
    actual_port = srv.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"
    sys.stdout.write(f"LockScope UI serving {Path(trace_dir).resolve()} at {url}\n")
    sys.stdout.write("Press Ctrl-C to stop.\n")
    sys.stdout.flush()
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
