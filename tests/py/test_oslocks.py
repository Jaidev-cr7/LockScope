"""Tests for oslocks.py and sampler.py (ARCHITECTURE.md §14, T3-07)."""

from __future__ import annotations

import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

try:
    import fcntl
except ImportError:
    fcntl = None

from lockscope.ingest import validate_record_fields
from lockscope.oslocks import (
    PENDING_BYTE,
    RESERVED_BYTE,
    SHARED_FIRST,
    SHM_BASE,
    SHM_DMS_BYTE,
    decode_sqlite_lock,
    get_os_lock_capability,
    is_blocker_lock,
    parse_proc_locks,
    parse_proc_stat_start_ticks,
    read_proc_metadata,
    sample_windows_locks,
)
from lockscope.sampler import LockSampler, sample_db_locks

# 12 realistic /proc/locks fixture lines
PROC_LOCKS_FIXTURE = "\n".join([
    # 1. Main DB PENDING lock (POSIX WRITE)
    "1: POSIX  ADVISORY  WRITE 1001 08:01:900001 1073741824 1073741824",
    # 2. Main DB RESERVED lock (POSIX WRITE)
    "2: POSIX  ADVISORY  WRITE 1002 08:01:900001 1073741825 1073741825",
    # 3. Main DB SHARED lock (POSIX READ)
    "3: POSIX  ADVISORY  READ  1003 08:01:900001 1073741826 1073742335",
    # 4. Main DB EXCLUSIVE lock (POSIX WRITE on SHARED range)
    "4: POSIX  ADVISORY  WRITE 1004 08:01:900001 1073741826 1073742335",
    # 5. Blocked waiter line (`->`)
    "4: -> POSIX  ADVISORY  WRITE 1005 08:01:900001 1073741825 1073741825",
    # 6. WAL WRITE slot (shm byte 120)
    "5: POSIX  ADVISORY  WRITE 2001 fc:02:800002 120 120",
    # 7. WAL CKPT slot (shm byte 121)
    "6: POSIX  ADVISORY  WRITE 2002 fc:02:800002 121 121",
    # 8. WAL READ2 slot (shm byte 125)
    "7: POSIX  ADVISORY  READ  2003 fc:02:800002 125 125",
    # 9. WAL multi-slot range (WAL_ALL_BUT_WRITE: bytes 121..127)
    "8: POSIX  ADVISORY  WRITE 2004 fc:02:800002 121 127",
    # 10. WAL deadman switch (shm byte 128 -> SHM_DMS, NOT a blocker)
    "9: POSIX  ADVISORY  READ  2005 fc:02:800002 128 128",
    # 11. FLOCK with EOF
    "10: FLOCK  ADVISORY  WRITE 3001 00:25:77777 0 EOF",
    # 12. OFDLCK with pid -1 (cross-fd / no single pid)
    "11: OFDLCK ADVISORY  READ  -1 08:01:900001 1073741826 1073742335",
    # 13. Cross-PID-namespace entry with pid 0
    "12: POSIX  ADVISORY  WRITE 0 08:01:900001 1073741825 1073741825",
])


class TestOsLocksAndSampler(unittest.TestCase):
    def test_parse_12_plus_proc_locks_fixtures(self) -> None:
        entries = parse_proc_locks(PROC_LOCKS_FIXTURE)
        self.assertEqual(len(entries), 13)

        # Hex maj:min converted to decimal dev_ino
        self.assertEqual(entries[0].dev_ino, "8:1:900001")
        self.assertEqual(entries[5].dev_ino, "252:2:800002")

        # Main DB decoding
        self.assertEqual(decode_sqlite_lock("db", entries[0].start, entries[0].end, entries[0].mode), "PENDING")
        self.assertEqual(decode_sqlite_lock("db", entries[1].start, entries[1].end, entries[1].mode), "RESERVED")
        self.assertEqual(decode_sqlite_lock("db", entries[2].start, entries[2].end, entries[2].mode), "SHARED")
        self.assertEqual(decode_sqlite_lock("db", entries[3].start, entries[3].end, entries[3].mode), "EXCLUSIVE")

        # Waiter flag
        self.assertTrue(entries[4].waiting)
        self.assertEqual(entries[4].pid, 1005)

        # SHM decoding
        self.assertEqual(decode_sqlite_lock("shm", entries[5].start, entries[5].end), "WAL_WRITE")
        self.assertEqual(decode_sqlite_lock("shm", entries[6].start, entries[6].end), "WAL_CKPT")
        self.assertEqual(decode_sqlite_lock("shm", entries[7].start, entries[7].end), "WAL_READ2")
        self.assertEqual(decode_sqlite_lock("shm", entries[8].start, entries[8].end), "WAL_CKPT..WAL_READ4")
        dms = decode_sqlite_lock("shm", entries[9].start, entries[9].end)
        self.assertEqual(dms, "SHM_DMS")
        self.assertFalse(is_blocker_lock(dms))
        self.assertTrue(is_blocker_lock("WAL_WRITE"))

        # FLOCK EOF
        self.assertEqual(entries[10].kind, "FLOCK")
        self.assertIsNone(entries[10].end)

        # OFDLCK pid -1 and namespace pid 0
        self.assertEqual(entries[11].kind, "OFDLCK")
        self.assertEqual(entries[11].pid, 0)
        self.assertFalse(entries[11].pid_ns_ok)
        self.assertEqual(entries[12].pid, 0)
        self.assertFalse(entries[12].pid_ns_ok)

    def test_proc_stat_parsing_with_tricky_comm(self) -> None:
        # comm contains spaces and parentheses!
        stat_line = (
            "12345 (my (weird) proc) S 1 12345 12345 0 -1 4194304 "
            "100 0 0 0 10 20 0 0 20 0 1 0 987654321 100000 500"
        )
        self.assertEqual(parse_proc_stat_start_ticks(stat_line), 987654321)

    def test_missing_or_unreadable_proc_records_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            meta, gaps = read_proc_metadata(99999999, target_dev_ino="8:1:1", proc_root=td)
            self.assertEqual(meta["pid"], 99999999)
            self.assertGreaterEqual(len(gaps), 3)

    @unittest.skipUnless(
        sys.platform == "linux" and fcntl is not None,
        "Linux /proc/locks live self-lock sampling test",
    )
    def test_live_self_lock_sampling(self) -> None:
        """Acquire a real POSIX RESERVED byte-range lock and verify sample_db_locks() sees it."""
        with tempfile.TemporaryDirectory() as td:
            db_file = Path(td) / "live_test.db"
            db_file.write_bytes(b"SQLite format 3\x00" + b"\x00" * 4080)

            fd = os.open(db_file, os.O_RDWR)
            try:
                # Place a POSIX F_WRLCK at RESERVED_BYTE (len=1) via fcntl.fcntl(F_SETLK)
                # Linux x86_64/arm64 struct flock: short l_type, short l_whence, off_t l_start, off_t l_len, pid_t l_pid
                flock_data = struct.pack("hhllh", fcntl.F_WRLCK, os.SEEK_SET, RESERVED_BYTE, 1, 0)
                fcntl.fcntl(fd, fcntl.F_SETLK, flock_data)

                snap = sample_db_locks(db_file, seq=0)
                errs = validate_record_fields(snap)
                self.assertEqual(errs, [], f"invalid os_snapshot: {errs}")

                my_pid = os.getpid()
                matching = [
                    row for row in snap["locks"]
                    if row["pid"] == my_pid and row["decoded"] == "RESERVED"
                ]
                self.assertGreaterEqual(len(matching), 1, f"expected RESERVED lock for pid {my_pid}, got {snap}")
                self.assertEqual(matching[0]["kind"], "POSIX")
                self.assertEqual(matching[0]["mode"], "WRITE")
                self.assertEqual(matching[0]["file"], "db")

                # Verify change-only LockSampler emits once when unchanged
                sampler = LockSampler(db_file)
                s1 = sampler.sample_if_changed()
                s2 = sampler.sample_if_changed()
                self.assertIsNotNone(s1)
                self.assertIsNone(s2)
            finally:
                os.close(fd)

    def test_os_lock_capability_and_windows_gap(self) -> None:
        self.assertEqual(get_os_lock_capability("linux")["granularity"], "full_proc_locks")
        self.assertEqual(get_os_lock_capability("darwin")["granularity"], "f_getlk_single_holder")
        self.assertFalse(get_os_lock_capability("win32")["supported"])
        locks, gaps = sample_windows_locks("/tmp/nonexistent.db")
        self.assertEqual(locks, [])
        self.assertTrue(any("windows_no_proc_locks_api" in g for g in gaps))


if __name__ == "__main__":
    unittest.main()
