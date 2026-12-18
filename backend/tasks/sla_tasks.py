"""Celery task wrapper for the shared SLA recalculation service.

The task only owns the session and translates the run id; all batching,
locking, baselining and audit logic lives in
:mod:`services.findings.sla_recalc`, which the operator script also calls.

Redelivery is safe: the service resumes an ordinary ``pending``/``running``/
``failed`` run from its committed keyset cursor, and a completed run is a
no-op. A run terminally failed as ``abandoned`` (a stale run replaced by
``create_run``) is final: redelivery returns without writing. Start a new run
instead of re-invoking the abandoned one.
"""

from __future__ import annotations

import uuid
from typing import Any

from services.findings.sla_recalc import execute_run
from utils.database import SessionLocal
from utils.logger import logger
from workers.celery_app import celery


@celery.task(
    bind=True,
    name="tasks.sla.recalculate_sla_deadlines",
    max_retries=0,
)
def recalculate_sla_deadlines(self, run_id: str) -> dict[str, Any]:
    """Process (or resume) one recalculation run."""
    db = SessionLocal()
    try:
        run = execute_run(db, uuid.UUID(str(run_id)))
        result = {
            "run_id": str(run.id),
            "status": run.status,
            "mode": run.mode,
            "dry_run": run.dry_run,
            "scanned": run.scanned,
            "written": run.written,
            "baselined": run.baselined,
            "unchanged": run.unchanged,
            "ineligible": run.ineligible,
            "snapshot_severity_drift": run.snapshot_severity_drift,
        }
        logger.info(
            "sla_recalculation_finished run_id=%s status=%s scanned=%s "
            "written=%s baselined=%s",
            result["run_id"],
            result["status"],
            result["scanned"],
            result["written"],
            result["baselined"],
        )
        return result
    finally:
        db.close()
