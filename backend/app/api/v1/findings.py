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
from app.core.permissions import Permission
from app.api.deps import Principal, require_permissions_dep
from app.db.session import get_db

router = APIRouter(prefix="/findings", tags=["findings"])

_FINDINGS_DEP = require_permissions_dep(Permission.FINDING_READ)


@router.get("")
async def list_findings(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    severity: str | None = None,
    category: str | None = None,
    asset_id: int | None = None,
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

    total = query.count()

    items = (
        query.order_by(Finding.created_at.desc())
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
                "asset_name": _asset_name(db, f.asset_id, principal.organization_id),
            }
            for f in items
        ],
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

        if new_status == "resolved":
            finding.resolved_at = datetime.now(timezone.utc)
            finding.resolved_by = principal.user.id
        elif new_status == "accepted_risk":
            finding.suppression_reason = justification
            finding.suppressed_by = principal.user.id

    # Assignment
    if "assigned_to" in body and assigned_to != finding.assigned_to:
        if assigned_to is not None:
            from models.user import User

            assignee = db.query(User).filter(
                User.id == assigned_to,
                User.organization_id == principal.organization_id,
            ).first()
            if not assignee:
                from app.core.errors import NotFoundError

                raise NotFoundError("Assignee not found", code="assignee_not_found")

            if Permission.FINDING_ASSIGN not in principal.permissions:
                from app.core.errors import ForbiddenError

                raise ForbiddenError(
                    "Missing permission: finding:assign", code="forbidden"
                )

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