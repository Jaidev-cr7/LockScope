"""S10: Repeated lock acquisition & release (healthy high-frequency short txns).

3 connections performing 500 short healthy transactions total with busy_timeout=5000.
GT: `gt_expect_none` (healthy workload, 0 warnings expected).
"""

from __future__ import annotations

import os
import threading
from pathlib import Path

from harness.common import GroundTruthLogger, RunContext
from harness.scenarios._helpers import init_db, open_instrumented, run_in_subprocess


def _body(db_path: str, gt_path: str, txns_per_worker: int) -> None:
    gt = GroundTruthLogger(gt_path)
    barrier = threading.Barrier(3)
    errors: list[BaseException] = []

    def worker(idx: int) -> None:
        tag = f"worker-{idx}"
        try:
            conn = open_instrumented(db_path, tag, busy_timeout_ms=5000)
            gt.log_worker(
                worker=tag,
                pid=os.getpid(),
                tid=threading.get_native_id(),
                role="bystander",
                conn_label=tag,
            )
            barrier.wait(timeout=10.0)
            for i in range(txns_per_worker):
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT INTO items(worker, val, pad) VALUES (?, ?, 'short')",
                    (tag, i),
                )
                conn.execute("COMMIT")
            conn.close()
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30.0)
    gt.close()
    if errors:
        raise errors[0]


def run(
    out_dir: Path,
    *,
    seed: int = 1,
    variant: str = "wal",
    scale: float = 1.0,
) -> Path:
    jmode = "WAL" if variant.lower() == "wal" else "DELETE"
    txns_per_worker = max(20, int(167 * scale))  # ~500 total at scale=1.0

    with RunContext(run_id=f"s10_{variant}_s{seed}", base_dir=out_dir, seed=seed) as ctx:
        init_db(ctx.db_path, journal_mode=jmode)
        ctx.gt.log_run(
            scenario="s10_repeated_ops",
            variant=variant,
            seed=seed,
            db_path=ctx.db_path,
            journal_mode=jmode,
            expected={"healthy": True},
        )
        ctx.gt.close()

        rc, out, err = run_in_subprocess(
            "harness.scenarios.s10_repeated_ops",
            "_body",
            {
                "db_path": str(ctx.db_path),
                "gt_path": str(ctx.gt_path),
                "txns_per_worker": txns_per_worker,
            },
            ctx.trace_dir,
        )
        if rc != 0:
            raise RuntimeError(f"s10 failed rc={rc}: {err}")

        with GroundTruthLogger(ctx.gt_path) as gt:
            gt.log_expect_none(reason="healthy repeated short transactions with busy_timeout=5000")
        return ctx.run_dir
