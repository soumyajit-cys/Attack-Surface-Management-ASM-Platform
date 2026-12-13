#!/usr/bin/env python3
"""Backfill SLA deadlines and seed pre-Slice-4 organizations (Phase 4b.5).

For every organization (or one with ``--org-id``):

1. if ``default_sla_policy_id IS NULL``, seed the built-in "Default" policy in
   its own transaction (organizations created before Slice 4 never got one);
2. run the shared ``backfill`` recalculation for that organization.

Idempotent and resumable: a completed backfill is skipped by its
``sla_evaluated_at IS NULL`` predicate, seeded orgs are not re-seeded, and an
in-flight backfill run is resumed from its committed cursor. A failure in one
organization is logged and the remaining organizations still run.

Usage:
    DATABASE_URL=... backend/venv/bin/python scripts/backfill_sla.py
    DATABASE_URL=... backend/venv/bin/python scripts/backfill_sla.py \
        --org-id 7 --dry-run --batch-size 200
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any


def _repo_backend_dir() -> Path:
    here = Path(__file__).resolve()
    return here.parent.parent / "backend"


def _run_one_org(
    db: Any, org_id: int, *, dry_run: bool, batch_size: int
) -> dict[str, Any]:
    from models import Organization, SlaRecalculationRun
    from services.findings.sla_recalc import (
        MODE_BACKFILL,
        create_run,
        execute_run,
    )
    from services.findings.sla_seed import seed_default_sla_policy

    seeded = False
    org = db.get(Organization, org_id)
    if org is None:
        raise LookupError(f"organization {org_id} does not exist")

    if org.default_sla_policy_id is None:
        seed_default_sla_policy(db, org_id)
        db.commit()
        seeded = True

    active = (
        db.query(SlaRecalculationRun)
        .filter(
            SlaRecalculationRun.organization_id == org_id,
            SlaRecalculationRun.status.in_(("pending", "running")),
        )
        .first()
    )
    if active is not None:
        if active.mode != MODE_BACKFILL:
            raise RuntimeError(
                f"organization {org_id} has an active {active.mode} run; "
                "refusing to hijack it"
            )
        if bool(active.dry_run) != bool(dry_run):
            raise RuntimeError(
                f"organization {org_id} has an active backfill with "
                f"dry_run={active.dry_run}; refusing to change its mode"
            )
        run_id = active.id
        resumed = True
    else:
        run = create_run(
            db,
            organization_id=org_id,
            mode=MODE_BACKFILL,
            dry_run=dry_run,
            batch_size=batch_size,
        )
        db.commit()
        run_id = run.id
        resumed = False

    run = execute_run(db, run_id)
    return {
        "organization_id": org_id,
        "seeded": seeded,
        "resumed": resumed,
        "run_id": str(run.id),
        "status": run.status,
        "dry_run": run.dry_run,
        "scanned": run.scanned,
        "would_set": run.would_set,
        "would_baseline": run.would_baseline,
        "written": run.written,
        "baselined": run.baselined,
        "unchanged": run.unchanged,
        "ineligible": run.ineligible,
        "snapshot_severity_drift": run.snapshot_severity_drift,
        "error_detail": run.error_detail,
    }


def _print_counts(result: dict[str, Any]) -> None:
    dry = " (dry run)" if result["dry_run"] else ""
    print(
        f"org={result['organization_id']} seeded={result['seeded']} "
        f"resumed={result['resumed']} status={result['status']}{dry} "
        f"scanned={result['scanned']} would_set={result['would_set']} "
        f"would_baseline={result['would_baseline']} "
        f"written={result['written']} baselined={result['baselined']} "
        f"unchanged={result['unchanged']} ineligible={result['ineligible']} "
        f"severity_drift={result['snapshot_severity_drift']}"
    )
    if result["error_detail"]:
        print(f"org={result['organization_id']} error={result['error_detail']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--org-id",
        type=int,
        default=None,
        help="Only process this organization id",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Compute counts without writing findings or events",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=500,
        help="Findings per transaction (1..5000, default 500)",
    )
    args = parser.parse_args(argv)

    if args.batch_size < 1 or args.batch_size > 5000:
        parser.error("--batch-size must be between 1 and 5000")

    if str(_repo_backend_dir()) not in sys.path:
        sys.path.insert(0, str(_repo_backend_dir()))

    from sqlalchemy.exc import SQLAlchemyError  # noqa: F401 - script error surface
    from models import Organization
    from utils.database import SessionLocal

    db = SessionLocal()
    failures = 0
    try:
        query = db.query(Organization.id).order_by(Organization.id.asc())
        if args.org_id is not None:
            query = query.filter(Organization.id == args.org_id)
        org_ids = [row[0] for row in query.all()]

        if not org_ids:
            print("no organizations matched")
            return 0

        for org_id in org_ids:
            try:
                result = _run_one_org(
                    db,
                    org_id,
                    dry_run=args.dry_run,
                    batch_size=args.batch_size,
                )
                _print_counts(result)
            except Exception as exc:  # noqa: BLE001 - isolate org failures
                db.rollback()
                failures += 1
                print(
                    f"org={org_id} FAILED: {type(exc).__name__}: {exc}",
                    file=sys.stderr,
                )
                # Keep processing the remaining organizations.
                continue
    finally:
        db.close()

    print(f"done: {len(org_ids) - failures} ok, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
