"""Analyzer configuration defaults (ARCHITECTURE.md §12-§13)."""

from __future__ import annotations

from dataclasses import dataclass, fields
from pathlib import Path
import tomllib
from typing import Any


@dataclass(slots=True)
class AnalyzerConfig:
    """Thresholds and tolerances for LockScope analysis."""

    min_wait_ms: float = 50.0
    long_write_ms: float = 1000.0
    idle_ms: float = 750.0
    idle_report_ms: float = 1500.0
    ckpt_reader_ms: float = 2000.0
    snapshot_release_ms: float = 50.0
    abandon_gap_ms: float = 2000.0
    abandon_sleep_mult: float = 5.0
    clock_skew_tol_ms: float = 50.0
    os_snapshot_window_ms: float = 250.0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AnalyzerConfig":
        valid = {f.name for f in fields(cls)}
        kwargs = {k: float(v) for k, v in data.items() if k in valid}
        return cls(**kwargs)

    @classmethod
    def from_toml(cls, path: Path | str) -> "AnalyzerConfig":
        raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        section = raw.get("analyzer", raw)
        if not isinstance(section, dict):
            return cls()
        return cls.from_dict(section)
