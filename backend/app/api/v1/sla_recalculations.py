"""SLA recalculation routes (Phase 4b.5, Slice 6).

``POST /organizations/sla-recalculations`` requests a backfill/recalculation
run (ORG_MANAGE + step-up) and returns 202 with the run id. The Celery task
calls the shared service, so the API never seeds a policy and never evaluates
findings inline.

``GET /organizations/sla-recalculations/{id}`` is the org-scoped status and
counts endpoint (FINDING_READ).
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from models import SlaRecalculationRun
from schemas.sla_recalculation import (
    SlaRecalculationRequest,
    SlaRecalculationResponse,
)
from services.findings.sla_recalc import create_run

from app.api.deps import (
    Principal,
    require_permissions_dep,
    require_step_up_dep,
)
from app.core.audit import record_audit
from app.core.errors import NotFoundError
from app.core.permissions import Permission
from app.db.session import get_db

router = APIRouter(
    prefix="/organizations/sla-recalculations",
    tags=["sla-recalculations"],
)

_READ_DEP = require_permissions_dep(Permission.FINDING_READ)
_WRITE_DEP = require_permissions_dep(Permission.ORG_MANAGE)
_STEPUP_DEP = require_step_up_dep()


@router.post(
    "",
    response_model=SlaRecalculationResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def start_sla_recalculation(
    request: Request,
    data: SlaRecalculationRequest,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    run = create_run(
        db,
        organization_id=principal.organization_id,
        mode=data.mode,
        dry_run=data.dry_run,
        asset_id=data.asset_id,
        policy_id=data.policy_id,
        requested_by=principal.user.id,
    )
    record_audit(
        db,
        organization_id=principal.organization_id,
        actor=principal.user.username,
        action="sla_policy.recalculation_requested",
        details={
            "run_id": str(run.id),
            "mode": data.mode,
            "dry_run": data.dry_run,
            "asset_id": data.asset_id,
            "policy_id": data.policy_id,
        },
        request=request,
    )
    # Commit before dispatch: the eager/dev worker and real workers open their
    # own session and must see the run row.
    db.commit()
    db.refresh(run)

    from tasks.sla_tasks import recalculate_sla_deadlines

    recalculate_sla_deadlines.delay(str(run.id))

    # Eager mode (tests, ``task_always_eager``) has already completed the run;
    # in production this simply re-reads the pending row.
    db.expire_all()
    return db.get(SlaRecalculationRun, run.id)


@router.get("/{run_id}", response_model=SlaRecalculationResponse)
async def get_sla_recalculation(
    run_id: UUID,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_READ_DEP),
):
    run = (
        db.query(SlaRecalculationRun)
        .filter(
            SlaRecalculationRun.id == run_id,
            SlaRecalculationRun.organization_id == principal.organization_id,
        )
        .first()
    )
    if run is None:
        raise NotFoundError(
            "SLA recalculation run not found", code="sla_recalc_not_found"
        )
    return run
