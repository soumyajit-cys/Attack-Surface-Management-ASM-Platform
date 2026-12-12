"""Bulk finding workflow orchestration (Phase 4b.3).

All-or-nothing semantics: the whole batch is locked, tenant-scoped, version
checked and authorized before any ORM object is mutated. Any failure rolls the
transaction back, so a failed batch leaves neither partial findings nor audit
events behind.

Locking is explicit and deterministic: rows are fetched one at a time with
``SELECT ... FOR UPDATE`` in ascending finding-id order for both bulk
endpoints, which prevents deadlock cycles between overlapping batches and
with the single-finding PATCH. This module intentionally has no FastAPI
imports; it receives plain values and raises :mod:`app.core.errors` domain
errors.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any, Protocol

from sqlalchemy.orm import Session

from app.core.errors import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ValidationError,
)
from app.core.permissions import Permission
from models.finding import Finding
from models.finding_event import FindingEvent
from models.user import User
from services.findings.state_machine import (
    STATUS_PERMISSIONS,
    FindingStatus,
    requires_approver,
    requires_justification,
    validate_transition,
)
from services.findings.status_filters import (
    ACTIONABLE_STATUSES,
    DISMISSED_STATUSES,
)
from services.findings.sla import (
    SLA_CHANGE_EVENT_TYPE,
    SlaClockChange,
    apply_reopen,
    resolve_for_assets,
    sla_event_comment,
)

MAX_BATCH_SIZE = 100

_VALID_STATUSES = frozenset(status.value for status in FindingStatus)


class BulkItem(Protocol):
    """Structural type for a request item (``id`` + expected ``version``)."""

    id: int
    version: int


def _ordered_items(items: Sequence[BulkItem]) -> list[BulkItem]:
    """Validate batch bounds, reject duplicate ids, sort by ascending id."""
    if not items:
        raise ValidationError(
            "At least one finding is required", code="validation_error"
        )
    if len(items) > MAX_BATCH_SIZE:
        raise ValidationError(
            f"A maximum of {MAX_BATCH_SIZE} findings is allowed",
            code="validation_error",
        )

    ids = [item.id for item in items]
    duplicates = sorted(
        finding_id
        for finding_id, count in Counter(ids).items()
        if count > 1
    )
    if duplicates:
        raise ValidationError(
            "Duplicate finding ids",
            code="duplicate_finding_ids",
            details={"ids": duplicates},
        )

    return sorted(items, key=lambda item: item.id)


def _lock_findings(
    db: Session,
    *,
    organization_id: int,
    ordered_items: Sequence[BulkItem],
) -> dict[int, Finding]:
    """Acquire row locks in ascending id order inside the caller's tenant.

    Missing ids and ids owned by another organization collapse into the same
    ``finding_not_found`` error: the caller learns only about ids it supplied,
    never another tenant's titles, org ids or versions.
    """
    locked: dict[int, Finding] = {}
    missing: list[int] = []
    for item in ordered_items:
        finding = (
            db.query(Finding)
            .filter(
                Finding.id == item.id,
                Finding.organization_id == organization_id,
            )
            .with_for_update()
            .populate_existing()
            .first()
        )
        if finding is None:
            missing.append(item.id)
        else:
            locked[item.id] = finding

    if missing:
        raise NotFoundError(
            "Finding not found",
            code="finding_not_found",
            details={"ids": missing},
        )
    return locked


def _require_versions(
    locked: dict[int, Finding], ordered_items: Sequence[BulkItem]
) -> None:
    conflicts = [
        {
            "id": item.id,
            "expected": item.version,
            "current": locked[item.id].version,
        }
        for item in ordered_items
        if locked[item.id].version != item.version
    ]
    if conflicts:
        raise ConflictError(
            "Version conflict",
            code="version_conflict",
            details={"items": conflicts},
        )


def _require_status_permission(
    permissions: frozenset[Permission], target_status: str
) -> None:
    required = STATUS_PERMISSIONS.get(target_status)
    if required and Permission(required) not in permissions:
        raise ForbiddenError(
            f"Missing permission: {required}", code="forbidden"
        )
    if (
        requires_approver(target_status)
        and Permission.FINDING_ACCEPT_RISK not in permissions
    ):
        raise ForbiddenError(
            "Admin permission required for accepted_risk", code="forbidden"
        )


def _require_valid_transitions(
    locked: dict[int, Finding],
    ordered_items: Sequence[BulkItem],
    target_status: str,
) -> None:
    invalid: list[dict[str, Any]] = []
    for item in ordered_items:
        finding = locked[item.id]
        if finding.status == target_status:
            continue
        try:
            validate_transition(finding.status, target_status)
        except ValidationError:
            invalid.append(
                {
                    "id": item.id,
                    "from": finding.status,
                    "to": target_status,
                }
            )
    if invalid:
        raise ValidationError(
            "Invalid status transition",
            code="invalid_transition",
            details={"items": invalid},
        )


def _result(finding: Finding, *, changed: bool) -> dict[str, Any]:
    """Snapshot in-memory state after the (only) mutation pass."""
    return {
        "id": finding.id,
        "version": finding.version,
        "status": finding.status,
        "assigned_to": finding.assigned_to,
        "changed": changed,
    }


def _sla_change_event(
    *, finding_id: int, change: SlaClockChange, user_id: int
) -> FindingEvent:
    """Build the audit event for a reopen-driven clock change."""
    return FindingEvent(
        finding_id=finding_id,
        event_type=SLA_CHANGE_EVENT_TYPE,
        user_id=user_id,
        comment=sla_event_comment(change),
    )


def bulk_update_status(
    db: Session,
    *,
    organization_id: int,
    actor_id: int,
    permissions: frozenset[Permission],
    items: Sequence[BulkItem],
    target_status: str,
    justification: str | None = None,
) -> dict[str, Any]:
    """Apply one target status to every finding, atomically.

    Raises the v1 domain errors (403/404/409/422) before mutating anything.
    No-op items return ``changed=False`` without a version bump or event.
    """
    if target_status not in _VALID_STATUSES:
        raise ValidationError(
            f"Unknown status: {target_status}", code="validation_error"
        )

    ordered = _ordered_items(items)
    _require_status_permission(permissions, target_status)

    try:
        locked = _lock_findings(
            db, organization_id=organization_id, ordered_items=ordered
        )
        _require_versions(locked, ordered)
        _require_valid_transitions(locked, ordered, target_status)

        changing = [
            item
            for item in ordered
            if locked[item.id].status != target_status
        ]
        if (
            changing
            and requires_justification(target_status)
            and not justification
        ):
            raise ValidationError(
                "Justification required for this status",
                code="justification_required",
            )

        now = datetime.now(timezone.utc)
        events: list[FindingEvent] = []
        results: list[dict[str, Any]] = []
        updated_count = 0
        changed_asset_ids: set[int] = set()

        # Reopen restarts the SLA clock against the current effective bundle.
        # Pin one bundle per affected asset for the whole batch; never resolve
        # per finding.
        reopen_targets_clock = target_status in ACTIONABLE_STATUSES
        reopening_asset_ids = {
            locked[item.id].asset_id
            for item in changing
            if locked[item.id].status in DISMISSED_STATUSES
        }
        bundles = (
            resolve_for_assets(
                db, organization_id, asset_ids=reopening_asset_ids
            )
            if reopen_targets_clock and reopening_asset_ids
            else {}
        )

        # Nothing above mutated ORM state: only now do we apply the batch.
        for item in ordered:
            finding = locked[item.id]
            changed = finding.status != target_status
            if changed:
                old_status = finding.status
                is_reopen = (
                    old_status in DISMISSED_STATUSES
                    and target_status in ACTIONABLE_STATUSES
                )
                finding.status = target_status
                if target_status == "resolved":
                    finding.resolved_at = now
                    finding.resolved_by = actor_id
                elif target_status == "accepted_risk":
                    finding.suppression_reason = justification
                    finding.suppressed_by = actor_id
                if is_reopen:
                    change = apply_reopen(
                        bundles[finding.asset_id],
                        organization_id=organization_id,
                        severity=finding.severity,
                        category=finding.category,
                        reopened_at=now,
                        existing_due_at=finding.due_date,
                        existing_policy_id=finding.sla_policy_id,
                        existing_policy_version_id=finding.sla_policy_version_id,
                    )
                    for key, value in change.patch.items():
                        setattr(finding, key, value)
                    events.append(
                        _sla_change_event(
                            finding_id=finding.id,
                            change=change,
                            user_id=actor_id,
                        )
                    )
                finding.version += 1
                changed_asset_ids.add(finding.asset_id)
                events.append(
                    FindingEvent(
                        finding_id=finding.id,
                        event_type="status_change",
                        user_id=actor_id,
                        old_value=old_status,
                        new_value=target_status,
                        comment=justification,
                    )
                )
                updated_count += 1
            results.append(_result(finding, changed=changed))

        db.add_all(events)
        if changed_asset_ids:
            # Same transaction as the status mutations: recalculation failure
            # rolls back every status change and audit event in the batch.
            from services.scoring.risk_engine import recalculate_asset_risk_score

            for asset_id in sorted(changed_asset_ids):
                recalculate_asset_risk_score(db, asset_id)
        db.commit()
        return {"updated_count": updated_count, "items": results}
    except Exception:
        db.rollback()
        raise


def bulk_assign(
    db: Session,
    *,
    organization_id: int,
    actor_id: int,
    permissions: frozenset[Permission],
    items: Sequence[BulkItem],
    assigned_to: int | None,
) -> dict[str, Any]:
    """Assign or unassign every finding, atomically.

    ``FINDING_ASSIGN`` is required for both directions. The assignee must be a
    user in the caller's organization; missing/foreign assignees share one
    safe ``assignee_not_found`` response. No-op items do not bump the version
    or create an event.
    """
    if Permission.FINDING_ASSIGN not in permissions:
        raise ForbiddenError(
            "Missing permission: finding:assign", code="forbidden"
        )

    ordered = _ordered_items(items)

    if assigned_to is not None:
        assignee = (
            db.query(User)
            .filter(
                User.id == assigned_to,
                User.organization_id == organization_id,
            )
            .first()
        )
        if assignee is None:
            raise NotFoundError(
                "Assignee not found", code="assignee_not_found"
            )

    try:
        locked = _lock_findings(
            db, organization_id=organization_id, ordered_items=ordered
        )
        _require_versions(locked, ordered)

        events: list[FindingEvent] = []
        results: list[dict[str, Any]] = []
        updated_count = 0

        for item in ordered:
            finding = locked[item.id]
            changed = finding.assigned_to != assigned_to
            if changed:
                old_assignee = finding.assigned_to
                finding.assigned_to = assigned_to
                finding.version += 1
                events.append(
                    FindingEvent(
                        finding_id=finding.id,
                        event_type="assignment",
                        user_id=actor_id,
                        old_value=(
                            str(old_assignee) if old_assignee else None
                        ),
                        new_value=(
                            str(assigned_to) if assigned_to else None
                        ),
                    )
                )
                updated_count += 1
            results.append(_result(finding, changed=changed))

        db.add_all(events)
        db.commit()
        return {"updated_count": updated_count, "items": results}
    except Exception:
        db.rollback()
        raise
