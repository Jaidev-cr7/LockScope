"""Contract tests: schema <-> model.py <-> golden fixtures (T0-03)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from lockscope.model import LEGAL_SHM_FLAGS, RollbackLevel, SCHEMA_VERSION, WalSlot

ROOT = Path(__file__).resolve().parents[2]
EVENT_SCHEMA_PATH = ROOT / "schema" / "lockscope-event.schema.json"
GOLDEN_DIR = ROOT / "tests" / "fixtures" / "golden"


def validate_event_record(rec: dict, schema: dict) -> list[str]:
    errs: list[str] = []
    for req in schema["required"]:
        if req not in rec:
            errs.append(f"missing required field '{req}'")
    if rec.get("v") != SCHEMA_VERSION:
        errs.append(f"bad v={rec.get('v')}")
    t = rec.get("t")
    if t not in schema["properties"]["t"]["enum"]:
        errs.append(f"unknown event type '{t}'")
        return errs
    if isinstance(rec.get("ts"), int) and isinstance(rec.get("te"), int):
        if rec["te"] < rec["ts"]:
            errs.append(f"te ({rec['te']}) < ts ({rec['ts']})")
    for req in schema["record_required_fields"].get(t, []):
        if req not in rec:
            errs.append(f"type '{t}' missing required field '{req}'")
    if t == "shm_lock":
        fl = frozenset(rec.get("fl", []))
        if fl not in LEGAL_SHM_FLAGS:
            errs.append(f"illegal shm_lock flags {rec.get('fl')}")
        off = rec.get("off", -1)
        n = rec.get("n", 0)
        if not (0 <= off < 8 and n >= 1 and off + n <= 8):
            errs.append(f"illegal shm_lock range off={off} n={n}")
    return errs


class TestContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(EVENT_SCHEMA_PATH.read_text(encoding="utf-8"))

    def test_enums_match_schema(self) -> None:
        self.assertEqual(
            set(self.schema["properties"]["lvl_req"]["enum"]),
            {lvl.name for lvl in RollbackLevel},
        )
        self.assertEqual(WalSlot.WRITE, 0)
        self.assertEqual(WalSlot.CKPT, 1)
        self.assertEqual(WalSlot.RECOVER, 2)
        self.assertEqual(WalSlot.READ0, 3)
        self.assertEqual(WalSlot.READ4, 7)

    def test_golden_fixtures_valid(self) -> None:
        files = sorted(GOLDEN_DIR.glob("*.jsonl"))
        self.assertGreaterEqual(len(files), 3)
        for path in files:
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertGreater(len(lines), 0, f"{path} empty")
            for idx, line in enumerate(lines, 1):
                self.assertLessEqual(len(line.encode("utf-8")), 4096, f"{path}:{idx} > 4KiB")
                rec = json.loads(line)
                errs = validate_event_record(rec, self.schema)
                self.assertEqual(errs, [], f"{path}:{idx}: {errs}")

    def test_mutated_records_rejected(self) -> None:
        bad_time = {"v": 1, "t": "sleep", "p": "abc", "seq": 1, "ts": 200, "te": 100, "us": 10}
        self.assertTrue(validate_event_record(bad_time, self.schema))

        bad_shm = {
            "v": 1, "t": "shm_lock", "p": "abc", "seq": 2, "ts": 100, "te": 200,
            "file_no": 1, "db_no": 1, "conn_no": 1, "off": 0, "n": 1,
            "fl": ["LOCK", "UNLOCK"], "rc": 0, "ok": True, "ctx": "N",
            "shadow_shared": 0, "shadow_excl": 0,
        }
        self.assertTrue(validate_event_record(bad_shm, self.schema))

        missing_field = {"v": 1, "t": "lock", "p": "abc", "seq": 3, "ts": 100, "te": 200}
        self.assertTrue(validate_event_record(missing_field, self.schema))


if __name__ == "__main__":
    unittest.main()
