"""Tests for graph.py (chains, fan-in, PENDING mid-chain, Tarjan cycles, DOT, T3-04)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from lockscope.graph import build_blocking_graph, export_dot, node_key_str
from lockscope.ingest import ingest_traces
from lockscope.merge import merge_traces
from lockscope.model import BlockerObs, Interval, Wait
from lockscope.waits import ReplayResult, replay_and_reconstruct_waits


def _write_jsonl(path: Path, records: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records),
        encoding="utf-8",
    )


def _base_proc(p: str = "p1", n_conns: int = 4) -> list[dict]:
    recs: list[dict] = [
        {
            "v": 1, "t": "proc_start", "p": p, "seq": 0, "ts": 1000, "te": 1000, "tid": 1,
            "boot_id": "b1", "pid": 100, "start_ticks": 10, "mono_ns": 1000, "real_ns": 1000,
            "ver": "0.1.0", "sqlite_ver": "3.55.0", "base_vfs": "unix", "mode": "record",
        },
        {"v": 1, "t": "db_open", "p": p, "seq": 1, "ts": 1010, "te": 1010, "db_no": 1, "db_id": "8:1:10", "path": "/tmp/g.db", "dev": 1, "ino": 10},
    ]
    seq = 2
    for c in range(1, n_conns + 1):
        recs.append({"v": 1, "t": "file_open", "p": p, "seq": seq, "ts": 1010 + seq, "te": 1010 + seq, "file_no": c, "db_no": 1, "role": "main_db", "flags": 6, "rc": 0})
        seq += 1
        recs.append({"v": 1, "t": "conn_open", "p": p, "seq": seq, "ts": 1010 + seq, "te": 1010 + seq, "conn_no": c, "tid_open": c})
        seq += 1
        recs.append({"v": 1, "t": "conn_bind", "p": p, "seq": seq, "ts": 1010 + seq, "te": 1010 + seq, "conn_no": c, "file_no": c, "db_no": 1, "via": "file_pointer"})
        seq += 1
        recs.append({"v": 1, "t": "conn_tag", "p": p, "seq": seq, "ts": 1010 + seq, "te": 1010 + seq, "conn_no": c, "tag": f"c{c}"})
        seq += 1
    return recs


class TestBlockingGraph(unittest.TestCase):
    def test_pending_mid_chain_and_multi_reader_fan_in(self) -> None:
        """new_reader (c4) -> PENDING_writer (c3) -> SHARED_readers (c1, c2)."""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "proc-p1.jsonl"
            recs = _base_proc("p1", n_conns=4)
            seq = len(recs)
            # c1 and c2 acquire SHARED
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": 2000, "te": 2100, "file_no": 1, "db_no": 1, "conn_no": 1, "lvl_req": "SHARED", "lvl_before": "NONE", "rc": 0, "ok": True, "ctx": "N"}); seq += 1
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": 2200, "te": 2300, "file_no": 2, "db_no": 1, "conn_no": 2, "lvl_req": "SHARED", "lvl_before": "NONE", "rc": 0, "ok": True, "ctx": "N"}); seq += 1
            # c3 acquires SHARED -> RESERVED, then fails EXCLUSIVE (becomes PENDING!)
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": 2400, "te": 2500, "file_no": 3, "db_no": 1, "conn_no": 3, "lvl_req": "SHARED", "lvl_before": "NONE", "rc": 0, "ok": True, "ctx": "N"}); seq += 1
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": 2600, "te": 2700, "file_no": 3, "db_no": 1, "conn_no": 3, "lvl_req": "RESERVED", "lvl_before": "SHARED", "rc": 0, "ok": True, "ctx": "N"}); seq += 1
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": 3000, "te": 3100, "file_no": 3, "db_no": 1, "conn_no": 3, "lvl_req": "EXCLUSIVE", "lvl_before": "RESERVED", "rc": 5, "ok": False, "ctx": "N"}); seq += 1
            recs.append({"v": 1, "t": "sleep", "p": "p1", "seq": seq, "ts": 3150, "te": 3150, "conn_no": 3, "us": 1000}); seq += 1
            # c4 (new reader) tries SHARED -> blocked by c3 (PENDING)
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": 3500, "te": 3600, "file_no": 4, "db_no": 1, "conn_no": 4, "lvl_req": "SHARED", "lvl_before": "NONE", "rc": 5, "ok": False, "ctx": "N"}); seq += 1
            recs.append({"v": 1, "t": "sleep", "p": "p1", "seq": seq, "ts": 3650, "te": 3650, "conn_no": 4, "us": 1000}); seq += 1
            # Keep waits open until 5000
            recs.append({"v": 1, "t": "unlock", "p": "p1", "seq": seq, "ts": 5000, "te": 5100, "file_no": 1, "db_no": 1, "conn_no": 1, "lvl_to": "NONE", "lvl_before": "SHARED", "rc": 0, "ctx": "N"}); seq += 1
            recs.append({"v": 1, "t": "unlock", "p": "p1", "seq": seq, "ts": 5200, "te": 5300, "file_no": 2, "db_no": 1, "conn_no": 2, "lvl_to": "NONE", "lvl_before": "SHARED", "rc": 0, "ctx": "N"}); seq += 1
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": 5400, "te": 5500, "file_no": 3, "db_no": 1, "conn_no": 3, "lvl_req": "EXCLUSIVE", "lvl_before": "PENDING", "rc": 0, "ok": True, "ctx": "N"}); seq += 1
            recs.append({"v": 1, "t": "unlock", "p": "p1", "seq": seq, "ts": 5600, "te": 5700, "file_no": 3, "db_no": 1, "conn_no": 3, "lvl_to": "NONE", "lvl_before": "EXCLUSIVE", "rc": 0, "ctx": "N"}); seq += 1
            recs.append({"v": 1, "t": "lock", "p": "p1", "seq": seq, "ts": 5800, "te": 5900, "file_no": 4, "db_no": 1, "conn_no": 4, "lvl_req": "SHARED", "lvl_before": "NONE", "rc": 0, "ok": True, "ctx": "N"}); seq += 1

            _write_jsonl(p, recs)
            bundle = ingest_traces(p)
            merged = merge_traces(bundle)
            replay = replay_and_reconstruct_waits(merged)
            graph = build_blocking_graph(merged, replay)

            # Root blockers should be c1 and c2 (NOT intermediate c3)
            roots = {node_key_str(r) for r in graph.root_blockers}
            self.assertIn("p1#1", roots)
            self.assertIn("p1#2", roots)

            # Should find 3-node chains: p1#4 -> p1#3 -> p1#1 and p1#4 -> p1#3 -> p1#2
            paths = {[node_key_str(n) for n in c.path] and tuple(node_key_str(n) for n in c.path) for c in graph.chains}
            self.assertIn(("p1#4", "p1#3", "p1#1"), paths)
            self.assertIn(("p1#4", "p1#3", "p1#2"), paths)
            self.assertEqual(graph.cycles, [])

            dot = export_dot(graph, conn_tags=bundle.conn_tags)
            self.assertIn("digraph LockScope", dot)
            self.assertIn('"p1#4" -> "p1#3"', dot)
            self.assertIn("(c1)", dot)

    def test_tarjan_cycle_deadlock_avoided_and_livelock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "proc-p1.jsonl"
            _write_jsonl(p, _base_proc("p1", n_conns=2))
            merged = merge_traces(ingest_traces(p))

            # Synthetic mutual-wait cycle with 0 sleeps on c2 -> deadlock_avoided_by_sqlite
            w1 = Wait(
                id="W1", waiter=("p1", 1), db_id="8:1:10", resource="rollback", level_req="RESERVED",
                first_fail=Interval(1000, 1100), end=Interval(3000, 3100), attempts=["p1:10"], sleeps=["p1:11"],
                blockers=[BlockerObs(holder=("p1", 2), holder_level="RESERVED", overlap=Interval(1000, 3000), certainty="exact")],
            )
            w2 = Wait(
                id="W2", waiter=("p1", 2), db_id="8:1:10", resource="rollback", level_req="RESERVED",
                first_fail=Interval(1500, 1600), end=Interval(2500, 2600), attempts=["p1:12"], sleeps=[],
                blockers=[BlockerObs(holder=("p1", 1), holder_level="SHARED", overlap=Interval(1500, 2500), certainty="exact")],
            )
            g1 = build_blocking_graph(merged, ReplayResult(waits=[w1, w2]))
            self.assertEqual(len(g1.cycles), 1)
            self.assertEqual(g1.cycles[0].verdict, "deadlock_avoided_by_sqlite")

            # Same cycle with sleeps on both -> potential_livelock
            w2.sleeps = ["p1:13"]
            g2 = build_blocking_graph(merged, ReplayResult(waits=[w1, w2]))
            self.assertEqual(len(g2.cycles), 1)
            self.assertEqual(g2.cycles[0].verdict, "potential_livelock")

    def test_wal_stale_snapshot_invalidated_by_edge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "proc-p1.jsonl"
            recs = _base_proc("p1", n_conns=2)
            seq = len(recs)
            # c1 starts READ1 at t=10_000_000
            recs.append({"v": 1, "t": "shm_lock", "p": "p1", "seq": seq, "ts": 10_000_000, "te": 10_001_000, "file_no": 1, "db_no": 1, "conn_no": 1, "off": 4, "n": 1, "fl": ["LOCK", "SHARED"], "rc": 0, "ok": True, "ctx": "S", "shadow_shared": 0, "shadow_excl": 0}); seq += 1
            # c2 acquires and releases WRITE at t=20_000_000..25_000_000 (commits!)
            recs.append({"v": 1, "t": "shm_lock", "p": "p1", "seq": seq, "ts": 20_000_000, "te": 20_001_000, "file_no": 2, "db_no": 1, "conn_no": 2, "off": 0, "n": 1, "fl": ["LOCK", "EXCLUSIVE"], "rc": 0, "ok": True, "ctx": "S", "shadow_shared": 0, "shadow_excl": 0}); seq += 1
            recs.append({"v": 1, "t": "shm_lock", "p": "p1", "seq": seq, "ts": 25_000_000, "te": 25_001_000, "file_no": 2, "db_no": 1, "conn_no": 2, "off": 0, "n": 1, "fl": ["UNLOCK", "EXCLUSIVE"], "rc": 0, "ok": True, "ctx": "S", "shadow_shared": 0, "shadow_excl": 1}); seq += 1
            # c1 acquires WRITE and releases it within 2ms (< snapshot_release_ms=50ms), then app_error 517
            recs.append({"v": 1, "t": "shm_lock", "p": "p1", "seq": seq, "ts": 30_000_000, "te": 30_001_000, "file_no": 1, "db_no": 1, "conn_no": 1, "off": 0, "n": 1, "fl": ["LOCK", "EXCLUSIVE"], "rc": 0, "ok": True, "ctx": "S", "shadow_shared": 16, "shadow_excl": 0}); seq += 1
            recs.append({"v": 1, "t": "shm_lock", "p": "p1", "seq": seq, "ts": 32_000_000, "te": 32_001_000, "file_no": 1, "db_no": 1, "conn_no": 1, "off": 0, "n": 1, "fl": ["UNLOCK", "EXCLUSIVE"], "rc": 0, "ok": True, "ctx": "S", "shadow_shared": 16, "shadow_excl": 1}); seq += 1
            recs.append({"v": 1, "t": "app_error", "p": "p1", "seq": seq, "ts": 32_100_000, "te": 32_100_000, "conn_no": 1, "rc": 5, "rcx": 517, "msg": "database is locked"}); seq += 1

            _write_jsonl(p, recs)
            merged = merge_traces(ingest_traces(p))
            replay = replay_and_reconstruct_waits(merged)
            graph = build_blocking_graph(merged, replay)

            self.assertEqual(len(graph.invalidations), 1)
            self.assertEqual(graph.invalidations[0].victim, ("p1", 1))
            self.assertEqual(graph.invalidations[0].invalidator, ("p1", 2))
            self.assertIsNotNone(graph.invalidations[0].app_error_ref)
            inv_edges = [e for e in graph.edges if e.kind == "invalidated_by"]
            self.assertEqual(len(inv_edges), 1)
            self.assertIn("style=dashed", export_dot(graph))


if __name__ == "__main__":
    unittest.main()
