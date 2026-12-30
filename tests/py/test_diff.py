"""Differential pass-through test suite (T1-03 / make test-passthrough).

Runs identical seeded workloads through ``build/diff_runner`` in three modes:
  - ``baseline``    (un-shimmed SQLite default VFS)
  - ``passthrough`` (LockScope VFS with recording disabled)
  - ``record``      (LockScope VFS with full event recording)

Verifies identical stdout digests, ``PRAGMA integrity_check == ok``, and
identical normalized logical SQL dump hashes across all three modes.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
DIFF_RUNNER = ROOT / "build" / "diff_runner"
JOURNAL_MODES = ("delete", "wal", "truncate", "persist", "memory")
DEFAULT_SEEDS = int(os.environ.get("LOCKSCOPE_DIFF_SEEDS", "10"))


def _dump_hash(db_path: Path) -> str:
    h = hashlib.sha256()
    conn = sqlite3.connect(str(db_path))
    try:
        for line in conn.iterdump():
            h.update(line.encode("utf-8"))
            h.update(b"\n")
    finally:
        conn.close()
    return h.hexdigest()


class TestDifferentialPassthrough(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not DIFF_RUNNER.exists():
            raise unittest.SkipTest(f"{DIFF_RUNNER} not built; run `make test-passthrough`")

    def _run_one(
        self,
        mode: str,
        jmode: str,
        seed: int,
        db_path: Path,
        trace_dir: Path | None = None,
    ) -> tuple[str, str]:
        env = os.environ.copy()
        if trace_dir is not None:
            env["LOCKSCOPE_DIR"] = str(trace_dir)
            env["LOCKSCOPE_FLUSH_MS"] = "2"
            env["LOCKSCOPE_RING_FILE"] = "0"
        res = subprocess.run(
            [str(DIFF_RUNNER), mode, jmode, str(seed), str(db_path)],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            msg=f"diff_runner failed (mode={mode}, jmode={jmode}, seed={seed}):\n"
            f"stdout={res.stdout}\nstderr={res.stderr}",
        )
        out = res.stdout.strip()
        self.assertIn("integrity=ok", out, msg=f"integrity check failed: {out}")
        return out, _dump_hash(db_path)

    def test_differential_all_journal_modes(self) -> None:
        seeds = list(range(1, DEFAULT_SEEDS + 1))
        for jmode in JOURNAL_MODES:
            with self.subTest(journal_mode=jmode):
                for seed in seeds:
                    with tempfile.TemporaryDirectory() as tmp:
                        tmp_p = Path(tmp)
                        trace_dir = tmp_p / "traces"
                        trace_dir.mkdir()

                        out_base, dump_base = self._run_one(
                            "baseline", jmode, seed, tmp_p / "base.db"
                        )
                        out_pass, dump_pass = self._run_one(
                            "passthrough", jmode, seed, tmp_p / "pass.db"
                        )
                        out_rec, dump_rec = self._run_one(
                            "record", jmode, seed, tmp_p / "rec.db", trace_dir=trace_dir
                        )

                        self.assertEqual(
                            out_pass,
                            out_base,
                            msg=f"passthrough diverged (jmode={jmode}, seed={seed})",
                        )
                        self.assertEqual(
                            out_rec,
                            out_base,
                            msg=f"record diverged (jmode={jmode}, seed={seed})",
                        )
                        self.assertEqual(
                            dump_pass,
                            dump_base,
                            msg=f"passthrough DB dump diverged (jmode={jmode}, seed={seed})",
                        )
                        self.assertEqual(
                            dump_rec,
                            dump_base,
                            msg=f"record DB dump diverged (jmode={jmode}, seed={seed})",
                        )

                        # Spot-check that record mode actually produced valid JSONL traces
                        if seed == 1:
                            jsonl_files = sorted(trace_dir.rglob("*.jsonl"))
                            self.assertTrue(
                                jsonl_files,
                                msg=f"record mode emitted no .jsonl traces in {trace_dir}",
                            )
                            total_records = 0
                            for jf in jsonl_files:
                                for line in jf.read_text(encoding="utf-8").splitlines():
                                    if not line.strip():
                                        continue
                                    rec = json.loads(line)
                                    self.assertEqual(rec.get("v"), 1)
                                    total_records += 1
                            self.assertGreater(total_records, 5)


if __name__ == "__main__":
    unittest.main()
