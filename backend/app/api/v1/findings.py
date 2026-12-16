"""``/api/v1/findings`` -- findings listener with pagination + filtering."""

from fastapi import APIRouter, Depends, Query, Header
from datetime import datetime, timezone
from fastapi.responses import Response
from sqlalchemy.orm import Session

from models.finding import Finding
from services.findings.state_machine import (
    FindingStatus,
    validate_transition,
    requires_justification,
    requires_approver,
    STATUS_PERMISSIONS,
)
from services.findings.status_filters import normalize_status_filter
from services.findings.status_filters import (
    ACTIONABLE_STATUSES,
    DISMISSED_STATUSES,
)
from services.findings.sla import (
    SLA_CHANGE_EVENT_TYPE,
    apply_reopen,
    resolve_for_asset,
    sla_event_comment,
    sla_state,
)
from app.core.permissions import Permission
from app.api.deps import Principal, require_permissions_dep
from app.db.session import get_db
from app.schemas.findings import (
    BulkAssignRequest,
    BulkResponse,
    BulkStatusRequest,
)
from services.findings.bulk import bulk_assign as bulk_assign_service
from services.findings.bulk import bulk_update_status as bulk_update_status_service

router = APIRouter(prefix="/findings", tags=["findings"])

_FINDINGS_DEP = require_permissions_dep(Permission.FINDING_READ)
_BULK_ASSIGN_DEP = require_permissions_dep(
    Permission.FINDING_READ, Permission.FINDING_ASSIGN
)


@router.post(
    "/bulk/status",
    response_model=BulkResponse,
    summary="Bulk update finding status",
)
async def bulk_update_findings_status(
    body: BulkStatusRequest,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_FINDINGS_DEP),
):
    """Apply one status to up to 100 findings, all-or-nothing.

    Each item is locked with ``SELECT FOR UPDATE`` in ascending id order and
    checked for tenant scope, expected version and a valid state transition
    before anything is mutated. Dependency-level ``finding:read`` plus the
    target's permission are required: ``finding:triage`` for
    ``open``/``in_progress``/``resolved``/``false_positive`` and
    ``finding:accept_risk`` for ``accepted_risk``. ``false_positive`` and
    ``accepted_risk`` need a batch justification.

    A no-op item returns ``changed=false`` with no version bump and no event.
    Stale versions return 409 ``version_conflict``; missing or cross-tenant
    ids share 404 ``finding_not_found``; invalid transitions and duplicate ids
    return 422. Nothing is written unless every item passes.
    """
    return bulk_update_status_service(
        db,
        organization_id=principal.organization_id,
        actor_id=principal.user.id,
        permissions=principal.permissions,
        items=body.items,
        target_status=body.status.value,
        justification=body.justification,
    )


@router.post(
    "/bulk/assign",
    response_model=BulkResponse,
    summary="Bulk assign or unassign findings",
)
async def bulk_assign_findings(
    body: BulkAssignRequest,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_BULK_ASSIGN_DEP),
):
    """Assign or unassign up to 100 findings, all-or-nothing.

    Requires ``finding:read`` and ``finding:assign`` for both assignment and
    unassignment (``assigned_to: null``). The assignee must belong to the
    caller's organization; missing or foreign assignees share 404
    ``assignee_not_found``. Items are locked in ascending id order, version
    checked, then mutated once each: one version bump and one ``assignment``
    event per changed finding. No-ops return ``changed=false`` with no event.
    A stale version returns 409 ``version_conflict``; missing or cross-tenant
    ids share 404 ``finding_not_found``; nothing is written on failure.
    """
    return bulk_assign_service(
        db,
        organization_id=principal.organization_id,
        actor_id=principal.user.id,
        permissions=principal.permissions,
        items=body.items,
        assigned_to=body.assigned_to,
    )


@router.get("")
async def list_findings(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    severity: str | None = None,
    category: str | None = None,
    asset_id: int | None = None,
    status: list[str] | None = Query(default=None),
    db: Session = Depends(get_db),
    principal: Principal = Depends(_FINDINGS_DEP),
):
    query = db.query(Finding).filter(
        Finding.organization_id == principal.organization_id
    )

    if severity:
        query = query.filter(Finding.severity == severity)
    if category:
        query = query.filter(Finding.category == category)
    if asset_id:
        query = query.filter(Finding.asset_id == asset_id)
    statuses = normalize_status_filter(status)
    if statuses:
        query = query.filter(Finding.status.in_(statuses))

    total = query.count()

    items = (
        query.order_by(Finding.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    # One ``now`` for the whole page: every row is classified against the
    # same instant and no per-finding query is issued for SLA state.
    now = datetime.now(timezone.utc)

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": f.id,
                "asset_id": f.asset_id,
                "title": f.title,
                "severity": f.severity,
                "category": f.category,
                "description": f.description,
                "recommendation": f.recommendation,
                "cve_ids": getattr(f, "cve_ids", None),
                "cvss_score": getattr(f, "cvss_score", None),
                "created_at": f.created_at,
                "status": f.status,
                "assigned_to": f.assigned_to,
                "version": f.version,
                "resolved_at": f.resolved_at,
                "first_seen_at": f.first_seen_at,
                "last_seen_at": f.last_seen_at,
                "due_date": f.due_date,
                "sla_evaluated_at": f.sla_evaluated_at,
                "sla_policy_id": f.sla_policy_id,
                "sla_state": _sla_state_for(f, now),
                "asset_name": _asset_name(db, f.asset_id, principal.organization_id),
            }
            for f in items
        ],
    }


def _sla_state_for(finding: Finding, now: datetime) -> str:
    """Stored-columns-only SLA classification (no policy-table reads)."""
    return sla_state(
        due_date=finding.due_date,
        sla_evaluated_at=finding.sla_evaluated_at,
        status=finding.status,
        now=now,
    )


def _sla_detail(db: Session, finding: Finding) -> dict | None:
    """Build the detail ``sla`` object from the stored snapshot.

    The snapshot is authoritative for evaluation facts (anchor, rule,
    duration, resolution source). A single query resolves the display name of
    the referenced policy; no live rules are re-read.
    """
    snapshot = finding.sla_evaluation
    if not isinstance(snapshot, dict):
        return None

    policy_name = None
    if finding.sla_policy_id is not None:
        from models.sla_policy import SlaPolicy

        policy_name = (
            db.query(SlaPolicy.name)
            .filter(
                SlaPolicy.id == finding.sla_policy_id,
                SlaPolicy.organization_id == finding.organization_id,
            )
            .scalar()
        )

    return {
        "matched": snapshot.get("matched"),
        "policy_version_number": snapshot.get("version_number"),
        "rule_priority": snapshot.get("rule_priority"),
        "duration_days": snapshot.get("duration_days"),
        "anchor": snapshot.get("anchor"),
        "anchor_source": snapshot.get("anchor_source"),
        "resolution_source": snapshot.get("resolution_source"),
        "due_at": snapshot.get("due_at"),
        "policy_name": policy_name,
    }


def _asset_name(db: Session, asset_id: int, org_id: int) -> str | None:
    from models.asset import Asset

    asset = db.query(Asset).filter(
        Asset.id == asset_id,
        Asset.organization_id == org_id,
    ).first()
    return asset.name if asset else None


@router.get("/{finding_id}")
async def get_finding(
    finding_id: int,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_FINDINGS_DEP),
):
    finding = db.query(Finding).filter(
        Finding.id == finding_id,
        Finding.organization_id == principal.organization_id,
    ).first()
    if not finding:
        from app.core.errors import NotFoundError

        raise NotFoundError("Finding not found", code="finding_not_found")

    now = datetime.now(timezone.utc)

    return {
        "id": finding.id,
        "asset_id": finding.asset_id,
        "asset_name": _asset_name(db, finding.asset_id, principal.organization_id),
        "organization_id": finding.organization_id,
        "title": finding.title,
        "severity": finding.severity,
        "category": finding.category,
        "description": finding.description,
        "recommendation": finding.recommendation,
        "cve_ids": getattr(finding, "cve_ids", None),
        "cvss_score": getattr(finding, "cvss_score", None),
        "created_at": finding.created_at,
        "updated_at": finding.updated_at,
        "status": finding.status,
        "assigned_to": finding.assigned_to,
        "version": finding.version,
        "resolved_at": finding.resolved_at,
        "first_seen_at": finding.first_seen_at,
        "last_seen_at": finding.last_seen_at,
        "due_date": finding.due_date,
        "sla_evaluated_at": finding.sla_evaluated_at,
        "sla_policy_id": finding.sla_policy_id,
        "sla_state": _sla_state_for(finding, now),
        "sla": _sla_detail(db, finding),
    }


@router.patch("/{finding_id}")
async def patch_finding(
    finding_id: int,
    body: dict,
    if_match: str | None = Header(None, alias="If-Match"),
    db: Session = Depends(get_db),
    principal: Principal = Depends(_FINDINGS_DEP),
):
    # Acquire row-level lock for atomic version check + update.
    finding = (
        db.query(Finding)
        .filter(
            Finding.id == finding_id,
            Finding.organization_id == principal.organization_id,
        )
        .with_for_update()
        .first()
    )
    if not finding:
        from app.core.errors import NotFoundError

        raise NotFoundError("Finding not found", code="finding_not_found")

    # Optimistic locking: require If-Match
    if if_match is None:
        from fastapi import HTTPException

        raise HTTPException(status_code=428, detail="If-Match header required")

    # Parse If-Match (expect "version" or quoted version)
    try:
        expected_version = int(if_match.strip().strip('"'))
    except ValueError:
        from fastapi import HTTPException

        raise HTTPException(status_code=428, detail="Invalid If-Match value")

    # Atomic version check under row lock.
    if finding.version != expected_version:
        from fastapi import HTTPException

        raise HTTPException(status_code=409, detail="Version conflict")

    # Validate fields
    allowed_fields = {"status", "assigned_to", "justification"}
    unknown = set(body.keys()) - allowed_fields
    if unknown:
        from app.core.errors import ValidationError

        raise ValidationError(
            f"Unknown fields: {unknown}", code="unknown_fields"
        )

    new_status = body.get("status")
    assigned_to = body.get("assigned_to", finding.assigned_to)
    justification = body.get("justification")

    workflow_changed = False
    status_changed = False

    # Status transition
    if new_status is not None and new_status != finding.status:
        # Check permission
        required_perm = STATUS_PERMISSIONS.get(new_status)
        if required_perm and Permission(required_perm) not in principal.permissions:
            from app.core.errors import ForbiddenError

            raise ForbiddenError(
                f"Missing permission: {required_perm}", code="forbidden"
            )

        validate_transition(finding.status, new_status)

        if requires_justification(new_status) and not justification:
            from app.core.errors import ValidationError

            raise ValidationError(
                "Justification required for this status", code="justification_required"
            )

        if requires_approver(new_status):
            if Permission.FINDING_ACCEPT_RISK not in principal.permissions:
                from app.core.errors import ForbiddenError

                raise ForbiddenError(
                    "Admin permission required for accepted_risk",
                    code="forbidden",
                )

        old_status = finding.status
        finding.status = new_status
        workflow_changed = True
        status_changed = True
        changed_at = datetime.now(timezone.utc)

        from models.finding_event import FindingEvent

        event = FindingEvent(
            finding_id=finding.id,
            event_type="status_change",
            user_id=principal.user.id,
            old_value=old_status,
            new_value=new_status,
            comment=justification,
        )
        db.add(event)

        # Reopen (dismissed -> actionable) restarts the SLA clock against the
        # current effective bundle, atomically with the status change above.
        if (
            old_status in DISMISSED_STATUSES
            and new_status in ACTIONABLE_STATUSES
        ):
            bundle = resolve_for_asset(
                db, principal.organization_id, finding.asset_id
            )
            change = apply_reopen(
                bundle,
                organization_id=principal.organization_id,
                severity=finding.severity,
                category=finding.category,
                reopened_at=changed_at,
                existing_due_at=finding.due_date,
                existing_policy_id=finding.sla_policy_id,
                existing_policy_version_id=finding.sla_policy_version_id,
            )
            for key, value in change.patch.items():
                setattr(finding, key, value)
            db.add(
                FindingEvent(
                    finding_id=finding.id,
                    event_type=SLA_CHANGE_EVENT_TYPE,
                    user_id=principal.user.id,
                    comment=sla_event_comment(change),
                )
            )

        if new_status == "resolved":
            finding.resolved_at = changed_at
            finding.resolved_by = principal.user.id
        elif new_status == "accepted_risk":
            finding.suppression_reason = justification
            finding.suppressed_by = principal.user.id

    # Assignment. FINDING_ASSIGN is required whenever assigned_to is supplied,
    # including an explicit null (unassign), so a viewer cannot clear an
    # assignee. The assignee must belong to the caller's organization.
    if "assigned_to" in body:
        if Permission.FINDING_ASSIGN not in principal.permissions:
            from app.core.errors import ForbiddenError

            raise ForbiddenError(
                "Missing permission: finding:assign", code="forbidden"
            )

        if assigned_to is not None:
            from models.user import User

            assignee = db.query(User).filter(
                User.id == assigned_to,
                User.organization_id == principal.organization_id,
            ).first()
            if not assignee:
                from app.core.errors import NotFoundError

                raise NotFoundError("Assignee not found", code="assignee_not_found")

        if assigned_to != finding.assigned_to:
            old_assignee = finding.assigned_to
            finding.assigned_to = assigned_to
            workflow_changed = True

            from models.finding_event import FindingEvent

            event = FindingEvent(
                finding_id=finding.id,
                event_type="assignment",
                user_id=principal.user.id,
                old_value=str(old_assignee) if old_assignee else None,
                new_value=str(assigned_to) if assigned_to else None,
            )
            db.add(event)

    if workflow_changed:
        finding.version += 1

    try:
        if status_changed:
            # Same transaction as the status mutation: a failure here rolls
            # back both the finding update and the risk-score write.
            from services.scoring.risk_engine import recalculate_asset_risk_score

            recalculate_asset_risk_score(db, finding.asset_id)
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(finding)

    return {
        "id": finding.id,
        "asset_id": finding.asset_id,
        "asset_name": _asset_name(db, finding.asset_id, principal.organization_id),
        "organization_id": finding.organization_id,
        "title": finding.title,
        "severity": finding.severity,
        "category": finding.category,
        "description": finding.description,
        "recommendation": finding.recommendation,
        "cve_ids": getattr(finding, "cve_ids", None),
        "cvss_score": getattr(finding, "cvss_score", None),
        "created_at": finding.created_at,
        "updated_at": finding.updated_at,
        "status": finding.status,
        "assigned_to": finding.assigned_to,
        "version": finding.version,
        "first_seen_at": finding.first_seen_at,
        "last_seen_at": finding.last_seen_at,
    }


@router.post("/{finding_id}/comments", status_code=201)
async def add_comment(
    finding_id: int,
    body: dict,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_FINDINGS_DEP),
):
    """Create a comment on a finding.

    The text is trimmed, must be 1-5000 characters after trimming, and is
    stored as a ``FindingEvent`` with ``event_type="comment"``. The author is
    always the authenticated principal: client-supplied ``user_id``,
    ``created_at`` and ``event_type`` are rejected as unknown fields.
    """
    finding = db.query(Finding).filter(
        Finding.id == finding_id,
        Finding.organization_id == principal.organization_id,
    ).first()
    if not finding:
        from app.core.errors import NotFoundError

        raise NotFoundError("Finding not found", code="finding_not_found")

    # Permission check
    if Permission.FINDING_TRIAGE not in principal.permissions:
        from app.core.errors import ForbiddenError

        raise ForbiddenError("Missing permission: finding:triage", code="forbidden")

    # Validate comment
    comment_text = body.get("comment")
    if not isinstance(comment_text, str) or not comment_text.strip():
        from app.core.errors import ValidationError

        raise ValidationError("Comment must be a non-empty string", code="invalid_comment")

    comment_text = comment_text.strip()
    if len(comment_text) > 5000:
        from app.core.errors import ValidationError

        raise ValidationError("Comment exceeds 5000 characters", code="comment_too_long")

    # Reject unknown fields
    allowed = {"comment"}
    unknown = set(body.keys()) - allowed
    if unknown:
        from app.core.errors import ValidationError

        raise ValidationError(f"Unknown fields: {unknown}", code="unknown_fields")

    from models.finding_event import FindingEvent

    event = FindingEvent(
        finding_id=finding.id,
        event_type="comment",
        user_id=principal.user.id,
        comment=comment_text,
    )
    db.add(event)
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(event)

    return {
        "id": event.id,
        "finding_id": event.finding_id,
        "event_type": event.event_type,
        "user_id": event.user_id,
        "comment": event.comment,
        "created_at": event.created_at,
    }


@router.get("/{finding_id}/comments")
async def list_comments(
    finding_id: int,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    principal: Principal = Depends(_FINDINGS_DEP),
):
    finding = db.query(Finding).filter(
        Finding.id == finding_id,
        Finding.organization_id == principal.organization_id,
    ).first()
    if not finding:
        from app.core.errors import NotFoundError

        raise NotFoundError("Finding not found", code="finding_not_found")

    from models.finding_event import FindingEvent

    query = db.query(FindingEvent).filter(
        FindingEvent.finding_id == finding_id,
        FindingEvent.event_type == "comment",
    )

    total = query.count()

    items = (
        query.order_by(FindingEvent.created_at.asc(), FindingEvent.id.asc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": e.id,
                "finding_id": e.finding_id,
                "event_type": e.event_type,
                "user_id": e.user_id,
                "comment": e.comment,
                "created_at": e.created_at,
            }
            for e in items
        ],
    }


@router.get(
    "/{finding_id}/timeline",
    summary="Get Timeline (accepted_risk = status_change + new_value)",
)
async def get_timeline(
    finding_id: int,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    principal: Principal = Depends(_FINDINGS_DEP),
):
    """Unified chronology of lifecycle events and comments.

    Event types are ``status_change``, ``assignment`` and ``comment``.
    Accepted-risk decisions stay a ``status_change`` whose ``new_value`` is
    ``"accepted_risk"`` (historical events are not reinterpreted), and the
    justification is preserved in ``comment``. Ordered by ``created_at``
    ascending with ``id`` ascending as the deterministic tie-break.
    """
    finding = db.query(Finding).filter(
        Finding.id == finding_id,
        Finding.organization_id == principal.organization_id,
    ).first()
    if not finding:
        from app.core.errors import NotFoundError

        raise NotFoundError("Finding not found", code="finding_not_found")

    from models.finding_event import FindingEvent

    query = db.query(FindingEvent).filter(
        FindingEvent.finding_id == finding_id,
    )

    total = query.count()

    items = (
        query.order_by(FindingEvent.created_at.asc(), FindingEvent.id.asc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": e.id,
                "finding_id": e.finding_id,
                "event_type": e.event_type,
                "user_id": e.user_id,
                "old_value": e.old_value,
                "new_value": e.new_value,
                "comment": e.comment,
                "created_at": e.created_at,
            }
            for e in items
        ],
    }