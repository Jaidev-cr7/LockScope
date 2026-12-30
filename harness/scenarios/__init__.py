"""Registry of all LockScope ground-truth scenarios (S01–S10) and healthy negatives (N1–N9)."""

from __future__ import annotations

from functools import partial
from pathlib import Path
from typing import Callable

from . import (
    neg_healthy,
    s01_two_writers,
    s02_mt_same_process,
    s03_multi_process,
    s04_long_write,
    s05_idle_txn,
    s06_stale_snapshot,
    s07_wal_ckpt_starvation,
    s08_competing_readers,
    s09_external_holder,
    s10_repeated_ops,
)

ScenarioFn = Callable[..., Path]

POSITIVE_SCENARIOS: dict[str, ScenarioFn] = {
    "s01": s01_two_writers.run,
    "s02": s02_mt_same_process.run,
    "s03": s03_multi_process.run,
    "s04": s04_long_write.run,
    "s05": s05_idle_txn.run,
    "s06": s06_stale_snapshot.run,
    "s07": s07_wal_ckpt_starvation.run,
    "s08": s08_competing_readers.run,
    "s09": s09_external_holder.run,
    "s10": s10_repeated_ops.run,
}

NEGATIVE_SCENARIOS: dict[str, ScenarioFn] = {
    f"n{i}": partial(neg_healthy.run_negative, f"n{i}")
    for i in range(1, 10)
}

ALL_SCENARIOS: dict[str, ScenarioFn] = {**POSITIVE_SCENARIOS, **NEGATIVE_SCENARIOS}

__all__ = [
    "ALL_SCENARIOS",
    "NEGATIVE_SCENARIOS",
    "POSITIVE_SCENARIOS",
]
