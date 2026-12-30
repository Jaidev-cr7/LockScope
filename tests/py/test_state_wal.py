"""Tests for state_wal.py (ARCHITECTURE.md §5.2, T3-02)."""

from __future__ import annotations

import unittest

from lockscope.model import Event, WalSlot
from lockscope.state_wal import WalStateMachine


def _shm(
    seq: int,
    ts: int,
    te: int,
    *,
    off: int,
    n: int,
    fl: list[str],
    ok: bool = True,
    rc: int = 0,
    shadow_shared: int = 0,
    shadow_excl: int = 0,
) -> Event:
    raw = {
        "v": 1,
        "t": "shm_lock",
        "p": "p1",
        "seq": seq,
        "ts": ts,
        "te": te,
        "off": off,
        "n": n,
        "fl": fl,
        "ok": ok,
        "rc": rc,
        "shadow_shared": shadow_shared,
        "shadow_excl": shadow_excl,
    }
    return Event(v=1, t="shm_lock", seq=seq, ts=ts, te=te, p="p1", raw=raw)


class TestWalStateMachine(unittest.TestCase):
    def test_multi_reader_sharing_and_checkpoint_conflict(self) -> None:
        sm = WalStateMachine("259:2:9003")
        r1 = ("p1", 1)
        r2 = ("p1", 2)
        ckpt = ("p1", 3)

        # Two readers both acquire SHARED on READ1 (slot 4) -> no conflict
        sm.apply_shm_lock(r1, _shm(1, 10, 20, off=WalSlot.READ1, n=1, fl=["LOCK", "SHARED"]))
        self.assertEqual(sm.conflicts(r2, WalSlot.READ1, 1, "SHARED"), [])
        sm.apply_shm_lock(r2, _shm(2, 30, 40, off=WalSlot.READ1, n=1, fl=["LOCK", "SHARED"]))

        # Checkpointer acquires CKPT (slot 1) EXCLUSIVE, then fails EXCLUSIVE on READ1
        sm.apply_shm_lock(ckpt, _shm(3, 50, 60, off=WalSlot.CKPT, n=1, fl=["LOCK", "EXCLUSIVE"]))
        conflicts = sm.conflicts(ckpt, WalSlot.READ1, 1, "EXCLUSIVE")
        self.assertEqual([(c.holder, c.holder_level) for c in conflicts], [(r1, "READ1:SHARED"), (r2, "READ1:SHARED")])
        self.assertEqual(sm.model_divergence, 0)

    def test_n_greater_than_1_expansion(self) -> None:
        sm = WalStateMachine("259:2:9003")
        rec = ("p1", 1)
        other = ("p1", 2)

        # WAL_ALL_BUT_WRITE: off=1, n=7 -> slots 1..7
        sm.apply_shm_lock(rec, _shm(1, 10, 20, off=1, n=7, fl=["LOCK", "EXCLUSIVE"]))
        self.assertIsNone(sm.excl[0])
        for slot in range(1, 8):
            self.assertEqual(sm.excl[slot], rec)
        self.assertEqual(sm.conn_masks(rec), (0, 0b11111110))

        # Another connection trying SHARED on READ3 (slot 6) conflicts with rec
        conflicts = sm.conflicts(other, WalSlot.READ3, 1, "SHARED")
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0].holder, rec)
        self.assertEqual(conflicts[0].holder_level, "READ3:EXCLUSIVE")

        # Unlock all 7 slots
        sm.apply_shm_lock(
            rec,
            _shm(2, 30, 40, off=1, n=7, fl=["UNLOCK", "EXCLUSIVE"], shadow_excl=0b11111110),
        )
        self.assertEqual(sm.conn_masks(rec), (0, 0))
        self.assertEqual(sm.model_divergence, 0)

    def test_wal_peek_and_implicit_releases(self) -> None:
        sm = WalStateMachine("259:2:9003")
        c1 = ("p1", 1)
        sm.apply_shm_lock(c1, _shm(1, 10, 20, off=WalSlot.WRITE, n=1, fl=["LOCK", "EXCLUSIVE"]))
        sm.apply_wal_peek(
            Event(
                v=1, t="wal_peek", seq=2, ts=25, te=25, p="p1",
                raw={
                    "mx_frame": 100,
                    "n_backfill": 40,
                    "n_backfill_attempted": 50,
                    "read_marks": [0, 40, 100, 0, 0],
                    "i_change": 9,
                    "torn": False,
                },
            )
        )
        assert sm.peek is not None
        self.assertEqual(sm.peek.mx_frame, 100)
        self.assertEqual(sm.peek.read_marks, (0, 40, 100, 0, 0))

        # shm_unmap(delete=1) releases held slots
        released = sm.apply_shm_unmap(
            c1,
            Event(v=1, t="shm_unmap", seq=3, ts=30, te=35, p="p1", raw={"delete": 1, "rc": 0}),
        )
        self.assertTrue(released)
        self.assertEqual(sm.conn_masks(c1), (0, 0))

    def test_shadow_mask_divergence_oracle(self) -> None:
        sm = WalStateMachine("259:2:9003")
        c1 = ("p1", 1)
        # Claim shadow_excl=1 (WRITE) when model has 0 -> divergence
        sm.apply_shm_lock(c1, _shm(1, 10, 20, off=WalSlot.CKPT, n=1, fl=["LOCK", "EXCLUSIVE"], shadow_excl=1))
        self.assertEqual(sm.model_divergence, 1)


if __name__ == "__main__":
    unittest.main()
