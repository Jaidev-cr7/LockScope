"""Unit and security tests for the LockScope Browser Web UI (ui_server.py & ui_static)."""

from __future__ import annotations

import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest

from lockscope.ui_server import (
    LockScopeHttpServer,
    STATIC_DIR,
    create_server,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLES_DIR = REPO_ROOT / "examples" / "traces"


def _write_jsonl(path: Path, records: list[dict]) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")


class _RunningServer:
    def __init__(self, trace_dir: Path) -> None:
        self.server = create_server(trace_dir, port=0)
        self.host, self.port = self.server.server_address
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "_RunningServer":
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2.0)

    def get(self, path: str) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            body = resp.read()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, headers, body
        finally:
            conn.close()


class TestLockScopeWebUI(unittest.TestCase):
    def _assert_security_headers(self, headers: dict[str, str]) -> None:
        self.assertIn("content-security-policy", headers)
        csp = headers["content-security-policy"]
        self.assertIn("default-src 'self'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        self.assertEqual(headers.get("cache-control"), "no-store")

    def test_binds_strictly_to_loopback_and_rejects_non_loopback(self) -> None:
        trace_dir = EXAMPLES_DIR / "two_writers_rollback"
        with _RunningServer(trace_dir) as srv:
            self.assertEqual(srv.host, "127.0.0.1")
            status, headers, body = srv.get("/")
            self.assertEqual(status, 200)
            self._assert_security_headers(headers)
            self.assertIn(b"<title>LockScope", body)

            for static_name in ("app.js", "styles.css"):
                st, hdrs, sbody = srv.get(f"/static/{static_name}")
                self.assertEqual(st, 200)
                self._assert_security_headers(hdrs)
                self.assertGreater(len(sbody), 100)

        with self.assertRaises(ValueError):
            LockScopeHttpServer(("0.0.0.0", 0), None, None)  # type: ignore[arg-type]

    def test_path_traversal_rejected_with_404(self) -> None:
        trace_dir = EXAMPLES_DIR / "two_writers_rollback"
        with _RunningServer(trace_dir) as srv:
            for bad_path in (
                "/static/../ui_server.py",
                "/static/%2e%2e/ui_server.py",
                "/static/..%2fui_server.py",
                "/static/nonexistent.js",
                "/static/index.html",
            ):
                status, headers, _ = srv.get(bad_path)
                self.assertEqual(status, 404, f"expected 404 for {bad_path}, got {status}")
                self._assert_security_headers(headers)

    def test_api_endpoints_on_all_three_shipped_example_traces(self) -> None:
        expected_traces = ("java_two_jvm", "two_writers_rollback", "wal_ckpt_starvation")
        for name in expected_traces:
            trace_dir = EXAMPLES_DIR / name
            self.assertTrue(trace_dir.is_dir(), f"missing example trace {trace_dir}")
            with _RunningServer(trace_dir) as srv:
                # /api/health
                st, hdrs, body = srv.get("/api/health")
                self.assertEqual(st, 200)
                self._assert_security_headers(hdrs)
                health = json.loads(body.decode("utf-8"))
                self.assertEqual(health["status"], "ok")
                self.assertIn("version", health)
                self.assertIn("platform", health)
                self.assertTrue(health["trace_dir"].endswith(name))

                # /api/report
                st, hdrs, body = srv.get("/api/report")
                self.assertEqual(st, 200)
                self._assert_security_headers(hdrs)
                data = json.loads(body.decode("utf-8"))
                self.assertEqual(data["report"]["schema"], "lockscope.report/1")
                tl = data["timeline"]
                for key in ("holds", "waits", "stmts", "t_min_ns", "t_max_ns", "connections"):
                    self.assertIn(key, tl)
                obs = data["observability"]
                for key in (
                    "dropped_events", "blind_windows", "model_divergence",
                    "ordering_overlaps", "ambiguous_connections", "wal_exclusive_no_shm",
                    "trace_v2_replaced", "ns_mismatch", "time_ns_drift",
                    "os_lock_capability", "warnings",
                ):
                    self.assertIn(key, obs)

                # /api/events pagination & filter
                st, hdrs, body = srv.get("/api/events?limit=10&offset=0")
                self.assertEqual(st, 200)
                self._assert_security_headers(hdrs)
                ev_page = json.loads(body.decode("utf-8"))
                self.assertGreater(ev_page["total"], 0)
                self.assertLessEqual(len(ev_page["events"]), 10)

    def test_xss_payload_in_trace_sql_is_safely_handled_and_no_innerhtml(self) -> None:
        xss_sql = "SELECT '<script>alert(1)</script>' FROM t;"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "proc-xss000000001.jsonl"
            _write_jsonl(p, [
                {
                    "v": 1, "t": "proc_start", "p": "xss000000001", "seq": 0, "ts": 1000, "te": 1000,
                    "boot_id": "boot-xss", "pid": 42, "start_ticks": 1, "mono_ns": 1000, "real_ns": 1000,
                    "ver": "0.1.0", "sqlite_ver": "3.45.0", "base_vfs": "unix", "mode": "record",
                },
                {"v": 1, "t": "db_open", "p": "xss000000001", "seq": 1, "ts": 1100, "te": 1100, "db_no": 1, "db_id": "8:1:1", "path": "/tmp/<b>x</b>.db", "dev": 1, "ino": 1},
                {"v": 1, "t": "file_open", "p": "xss000000001", "seq": 2, "ts": 1200, "te": 1200, "file_no": 1, "db_no": 1, "role": "main_db", "flags": 2, "rc": 0},
                {"v": 1, "t": "conn_open", "p": "xss000000001", "seq": 3, "ts": 1300, "te": 1300, "conn_no": 1, "tid_open": 1},
                {"v": 1, "t": "conn_bind", "p": "xss000000001", "seq": 4, "ts": 1400, "te": 1400, "conn_no": 1, "file_no": 1, "db_no": 1, "via": "open"},
                {"v": 1, "t": "sql_def", "p": "xss000000001", "seq": 5, "ts": 1500, "te": 1500, "sql_id": "s1", "len": len(xss_sql), "truncated": False, "text": xss_sql},
                {"v": 1, "t": "stmt_start", "p": "xss000000001", "seq": 6, "ts": 1600, "te": 1600, "conn_no": 1, "stmt_no": 1, "sql_id": "s1", "txn": "READ", "active_after": 1},
                {"v": 1, "t": "stmt_end", "p": "xss000000001", "seq": 7, "ts": 2000, "te": 2000, "conn_no": 1, "stmt_no": 1, "dur_ns": 400, "txn": "NONE", "active_after": 0},
                {"v": 1, "t": "proc_end", "p": "xss000000001", "seq": 8, "ts": 2500, "te": 2500, "reason": "exit", "events_emitted": 9, "events_dropped": 0},
            ])

            with _RunningServer(Path(td)) as srv:
                # HTML page never embeds raw trace payload
                st, _, html_bytes = srv.get("/")
                self.assertEqual(st, 200)
                self.assertNotIn(b"alert(1)", html_bytes)

                # JSON API safely carries SQL as JSON data (Content-Type: application/json)
                st, hdrs, rep_bytes = srv.get("/api/report")
                self.assertEqual(st, 200)
                self.assertTrue(hdrs["content-type"].startswith("application/json"))
                payload = json.loads(rep_bytes.decode("utf-8"))
                self.assertEqual(payload["timeline"]["stmts"][0]["sql_text"], xss_sql)

                st, hdrs, ev_bytes = srv.get("/api/events?type=sql_def")
                self.assertEqual(st, 200)
                ev_data = json.loads(ev_bytes.decode("utf-8"))
                self.assertEqual(ev_data["events"][0]["raw"]["text"], xss_sql)

        # Static XSS safety check on frontend assets
        app_js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
        index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", app_js)
        self.assertNotIn("outerHTML", app_js)
        self.assertNotIn("document.write", app_js)
        self.assertNotIn("eval(", app_js)
        self.assertNotIn("onclick=", index_html.lower())

    def test_dns_rebinding_host_and_origin_rejected(self) -> None:
        with _RunningServer(EXAMPLES_DIR / "wal_ckpt_starvation" / "traces") as srv:
            # Verify Referrer-Policy header is present on valid request
            st, hdrs, _ = srv.get("/api/health")
            self.assertEqual(st, 200)
            self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")

            # DNS rebinding: spoofed Host header must be rejected with 403
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            try:
                conn.request("GET", "/api/report", headers={"Host": f"attacker.example:{srv.port}"})
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 403)
            finally:
                conn.close()

            # Cross-origin browser request must be rejected with 403
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            try:
                conn.request("GET", "/api/report", headers={"Origin": "https://evil.example"})
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 403)
            finally:
                conn.close()

    def test_ring_recover_sanitizes_malicious_proc_id(self) -> None:
        from lockscope.recover import pack_ring_header, pack_ring_cell, recover_ring_file
        with tempfile.TemporaryDirectory() as td:
            rpath = Path(td) / "proc-safe001.ring"
            hdr = pack_ring_header(cell_count=4, flushed_upto=0, proc_id="../../evil")
            cell = pack_ring_cell(turn=1, seq=1, t_start_ns=100, t_end_ns=100, ev_type=27, a0=5)
            rpath.write_bytes(hdr + cell + b"\x00" * (256 * 3))
            out_path, count = recover_ring_file(rpath)
            self.assertEqual(count, 1)
            self.assertEqual(out_path.parent.resolve(), Path(td).resolve())
            self.assertEqual(out_path.name, "proc-safe001.recovered.jsonl")


if __name__ == "__main__":
    unittest.main()
