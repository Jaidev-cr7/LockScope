"""Tests for state_rollback.py (ARCHITECTURE.md §5.1, T3-01)."""

from __future__ import annotations

import unittest

from lockscope.model import Event, RollbackLevel
from lockscope.state_rollback import RollbackStateMachine, levels_conflict


def _ev(t: str, seq: int, ts: int, te: int, **raw: object) -> Event:
    payload = {"v": 1, "t": t, "p": "p1", "seq": seq, "ts": ts, "te": te, **raw}
    return Event(v=1, t=t, seq=seq, ts=ts, te=te, p="p1", raw=payload)


class TestRollbackStateMachine(unittest.TestCase):
    def test_exhaustive_5x3_conflict_matrix(self) -> None:
        expected = {
            # (held, req): conflict?
            (RollbackLevel.NONE, RollbackLevel.SHARED): False,
            (RollbackLevel.NONE, RollbackLevel.RESERVED): False,
            (RollbackLevel.NONE, RollbackLevel.EXCLUSIVE): False,
            (RollbackLevel.SHARED, RollbackLevel.SHARED): False,
            (RollbackLevel.SHARED, RollbackLevel.RESERVED): False,
            (RollbackLevel.SHARED, RollbackLevel.EXCLUSIVE): True,
            (RollbackLevel.RESERVED, RollbackLevel.SHARED): False,
            (RollbackLevel.RESERVED, RollbackLevel.RESERVED): True,
            (RollbackLevel.RESERVED, RollbackLevel.EXCLUSIVE): True,
            (RollbackLevel.PENDING, RollbackLevel.SHARED): True,
            (RollbackLevel.PENDING, RollbackLevel.RESERVED): True,
            (RollbackLevel.PENDING, RollbackLevel.EXCLUSIVE): True,
            (RollbackLevel.EXCLUSIVE, RollbackLevel.SHARED): True,
            (RollbackLevel.EXCLUSIVE, RollbackLevel.RESERVED): True,
            (RollbackLevel.EXCLUSIVE, RollbackLevel.EXCLUSIVE): True,
        }
        for (held, req), want in expected.items():
            with self.subTest(held=held.name, req=req.name):
                self.assertEqual(levels_conflict(req, held), want)

    def test_pending_inference_on_exclusive_failure(self) -> None:
        sm = RollbackStateMachine("259:2:1")
        c1 = ("p1", 1)
        c2 = ("p1", 2)
        c3 = ("p1", 3)

        # c1 acquires SHARED -> RESERVED; c2 holds SHARED
        sm.apply_lock(c1, _ev("lock", 1, 10, 20, lvl_req="SHARED", lvl_before="NONE", rc=0, ok=True))
        sm.apply_lock(c1, _ev("lock", 2, 30, 40, lvl_req="RESERVED", lvl_before="SHARED", rc=0, ok=True))
        sm.apply_lock(c2, _ev("lock", 3, 50, 60, lvl_req="SHARED", lvl_before="NONE", rc=0, ok=True))

        # c1 tries EXCLUSIVE -> fails BUSY because c2 holds SHARED; c1 transitions to PENDING!
        conflicts = sm.conflicts(c1, RollbackLevel.EXCLUSIVE)
        self.assertEqual([(c.holder, c.holder_level) for c in conflicts], [(c2, RollbackLevel.SHARED)])
        sm.apply_lock(c1, _ev("lock", 4, 70, 80, lvl_req="EXCLUSIVE", lvl_before="RESERVED", rc=5, ok=False))
        self.assertEqual(sm.get_level(c1), RollbackLevel.PENDING)

        # Now new reader c3 trying SHARED is blocked by c1 (PENDING)
        conflicts_c3 = sm.conflicts(c3, RollbackLevel.SHARED)
        self.assertEqual([(c.holder, c.holder_level) for c in conflicts_c3], [(c1, RollbackLevel.PENDING)])
        self.assertEqual(sm.model_divergence, 0)

    def test_unlock_and_implicit_file_close_release(self) -> None:
        sm = RollbackStateMachine("259:2:1")
        c1 = ("p1", 1)
        sm.apply_lock(c1, _ev("lock", 1, 10, 20, lvl_req="SHARED", lvl_before="NONE", rc=0, ok=True))
        sm.apply_lock(c1, _ev("lock", 2, 30, 40, lvl_req="RESERVED", lvl_before="SHARED", rc=0, ok=True))
        sm.apply_unlock(c1, _ev("unlock", 3, 50, 60, lvl_to="SHARED", lvl_before="RESERVED", rc=0))
        self.assertEqual(sm.get_level(c1), RollbackLevel.SHARED)

        released = sm.apply_file_close(
            c1,
            _ev("file_close", 4, 70, 80, rc=0, implicit_release={"lvl": "SHARED", "shm_shared": 0, "shm_excl": 0}),
        )
        self.assertTrue(released)
        self.assertEqual(sm.get_level(c1), RollbackLevel.NONE)
        self.assertEqual(sm.model_divergence, 0)

    def test_divergence_oracle_and_blind_resync(self) -> None:
        sm = RollbackStateMachine("259:2:1")
        c1 = ("p1", 1)
        # Outside blind window: lvl_before says SHARED but model has NONE -> divergence
        sm.apply_lock(c1, _ev("lock", 1, 10, 20, lvl_req="RESERVED", lvl_before="SHARED", rc=0, ok=True))
        self.assertEqual(sm.model_divergence, 1)

        # Inside blind window: lvl_before says NONE -> resyncs without incrementing divergence
        c2 = ("p1", 2)
        sm.apply_lock(c2, _ev("lock", 2, 30, 40, lvl_req="SHARED", lvl_before="NONE", rc=0, ok=True))
        sm.apply_lock(
            c2,
            _ev("lock", 3, 50, 60, lvl_req="SHARED", lvl_before="NONE", rc=0, ok=True),
            in_blind=True,
        )
        self.assertEqual(sm.model_divergence, 1)
        self.assertEqual(sm.get_level(c2), RollbackLevel.SHARED)


if __name__ == "__main__":
    unittest.main()
