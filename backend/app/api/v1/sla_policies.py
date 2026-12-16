"""``/api/v1/organizations/sla-policies`` -- SLA policy CRUD and versioning.

Phase 4b.5, Slice 2. Every query is scoped to ``principal.organization_id``;
client-supplied policy/version/rule ids are never trusted for tenancy.

Optimistic locking: draft mutations require ``If-Match: "<edit_version>"``
(missing -> 428, stale -> 409 ``sla_version_conflict``). Policy-level writes
lock the policy row and take no ``If-Match``.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, Request, Response, status
from sqlalchemy import func, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from models import (
    Asset,
    Finding,
    Organization,
    SlaPolicy,
    SlaPolicyAssignment,
    SlaPolicyRule,
    SlaPolicyVersion,
)
from schemas.sla_policy import (
    SlaActivateRequest,
    SlaAssignmentRequest,
    SlaAssignmentResponse,
    SlaDefaultPolicyRequest,
    SlaDefaultPolicyResponse,
    SlaPolicyCreate,
    SlaPolicyCreatedResponse,
    SlaPolicyDetailResponse,
    SlaPolicyResponse,
    SlaPolicyUpdate,
    SlaPolicyVersionDetailResponse,
    SlaPolicyVersionResponse,
    SlaReorderRequest,
    SlaRuleInput,
    SlaRulesPutRequest,
    SlaVersionCreate,
    SlaVersionUpdate,
)
from services.findings.sla_config import (
    ConditionValidationError,
    validate_conditions,
)

from app.api.deps import (
    Principal,
    require_permissions_dep,
    require_step_up_dep,
)
from app.core.audit import record_audit
from app.core.errors import (
    AppError,
    ConflictError,
    NotFoundError,
    PreconditionRequiredError,
    ValidationError,
)
from app.core.permissions import Permission
from app.db.session import get_db

router = APIRouter(prefix="/organizations/sla-policies", tags=["sla-policies"])
# Slice 4 adds two surfaces that are not nested under ``/sla-policies``:
# the organization default pointer and per-asset assignment.
default_router = APIRouter(prefix="/organizations", tags=["sla-policies"])
asset_router = APIRouter(prefix="/assets", tags=["sla-policies"])

_READ_DEP = require_permissions_dep(Permission.FINDING_READ)
_WRITE_DEP = require_permissions_dep(Permission.ORG_MANAGE)
_STEPUP_DEP = require_step_up_dep()

_DRAFT = "draft"
_PUBLISHED = "published"


# ── helpers ─────────────────────────────────────────────────────────────────


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _clean_name(name: str) -> str:
    cleaned = name.strip()
    if not cleaned:
        raise ValidationError(
            "Policy name must not be blank", code="sla_invalid_policy_name"
        )
    if len(cleaned) > 128:
        raise ValidationError(
            "Policy name must be at most 128 characters",
            code="sla_invalid_policy_name",
        )
    return cleaned


def _get_policy(
    db: Session,
    principal: Principal,
    policy_id: int,
    *,
    for_update: bool = False,
) -> SlaPolicy:
    query = db.query(SlaPolicy).filter(
        SlaPolicy.id == policy_id,
        SlaPolicy.organization_id == principal.organization_id,
    )
    if for_update:
        query = query.with_for_update()
    policy = query.first()
    if policy is None:
        raise NotFoundError("SLA policy not found", code="sla_policy_not_found")
    return policy


def _get_version(
    db: Session,
    policy: SlaPolicy,
    version_id: int,
    *,
    for_update: bool = False,
) -> SlaPolicyVersion:
    query = db.query(SlaPolicyVersion).filter(
        SlaPolicyVersion.id == version_id,
        SlaPolicyVersion.policy_id == policy.id,
    )
    if for_update:
        query = query.with_for_update()
    version = query.first()
    if version is None:
        raise NotFoundError(
            "SLA policy version not found", code="sla_policy_version_not_found"
        )
    return version


def _get_org_version(
    db: Session,
    principal: Principal,
    version_id: int,
    *,
    for_update: bool = False,
) -> SlaPolicyVersion:
    """Load a version visible to this org (any policy), for activation checks."""
    query = db.query(SlaPolicyVersion).filter(
        SlaPolicyVersion.id == version_id,
        SlaPolicyVersion.policy_id.in_(
            db.query(SlaPolicy.id).filter(
                SlaPolicy.organization_id == principal.organization_id
            )
        ),
    )
    if for_update:
        query = query.with_for_update()
    version = query.first()
    if version is None:
        raise NotFoundError(
            "SLA policy version not found", code="sla_policy_version_not_found"
        )
    return version


def _get_rule(
    db: Session, version: SlaPolicyVersion, rule_id: int
) -> SlaPolicyRule:
    rule = (
        db.query(SlaPolicyRule)
        .filter(
            SlaPolicyRule.id == rule_id,
            SlaPolicyRule.policy_version_id == version.id,
        )
        .first()
    )
    if rule is None:
        raise NotFoundError("SLA rule not found", code="sla_rule_not_found")
    return rule


def _rules_for_version(
    db: Session, version: SlaPolicyVersion
) -> list[SlaPolicyRule]:
    return (
        db.query(SlaPolicyRule)
        .filter(SlaPolicyRule.policy_version_id == version.id)
        .order_by(SlaPolicyRule.priority.asc(), SlaPolicyRule.id.asc())
        .all()
    )


def _validated_conditions(raw: dict[str, Any]) -> dict[str, Any]:
    try:
        return validate_conditions(raw)
    except ConditionValidationError as exc:
        raise ValidationError(str(exc), code="sla_invalid_condition") from exc


def _validate_rule_inputs(
    rules: list[SlaRuleInput],
) -> list[tuple[SlaRuleInput, UUID, dict[str, Any]]]:
    validated: list[tuple[SlaRuleInput, UUID, dict[str, Any]]] = []
    priorities: set[int] = set()
    keys: set[UUID] = set()
    for rule in rules:
        conditions = _validated_conditions(rule.conditions)
        if rule.priority in priorities:
            raise ConflictError(
                "Duplicate rule priority", code="sla_priority_duplicate"
            )
        priorities.add(rule.priority)
        key = rule.rule_key if rule.rule_key is not None else uuid4()
        if key in keys:
            raise ConflictError(
                "Duplicate rule key", code="sla_rule_key_conflict"
            )
        keys.add(key)
        validated.append((rule, key, conditions))
    return validated


def _require_if_match(version: SlaPolicyVersion, if_match: str | None) -> None:
    if if_match is None:
        raise PreconditionRequiredError("If-Match header required")
    raw = if_match.strip()
    if raw.startswith("W/"):
        raw = raw[2:].strip()
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        raw = raw[1:-1]
    try:
        expected = int(raw)
    except ValueError as exc:
        raise PreconditionRequiredError("Invalid If-Match value") from exc
    if expected != version.edit_version:
        raise ConflictError(
            "SLA policy version was modified by another request",
            code="sla_version_conflict",
        )


def _map_integrity_error(exc: IntegrityError) -> AppError:
    """Translate PostgreSQL constraint failures into the documented 4xx codes."""
    orig = getattr(exc, "orig", None)
    diag = getattr(orig, "diag", None)
    constraint = getattr(diag, "constraint_name", None)
    message = str(orig or exc)

    if constraint == "uq_sla_policies_org_name":
        return ConflictError(
            "An SLA policy with this name already exists",
            code="sla_policy_name_conflict",
        )
    if constraint in {"uq_sla_versions_one_draft", "uq_sla_versions_number"}:
        return ConflictError(
            "SLA policy already has a draft version",
            code="sla_version_conflict",
        )
    if constraint == "uq_sla_rules_priority":
        return ConflictError("Duplicate rule priority", code="sla_priority_duplicate")
    if constraint == "uq_sla_rules_key":
        return ConflictError("Duplicate rule key", code="sla_rule_key_conflict")
    if constraint == "ck_sla_policies_name_not_blank":
        return ValidationError(
            "Policy name must not be blank", code="sla_invalid_policy_name"
        )
    if constraint and constraint.startswith("ck_sla_rules_"):
        return ValidationError("Invalid SLA rule value", code="sla_invalid_rule")
    if constraint == "fk_sla_policies_active_version":
        return ConflictError(
            "Active version must be a published version of the same policy",
            code="sla_wrong_policy",
        )
    if constraint == "fk_sla_rules_policy_version":
        return NotFoundError(
            "SLA policy version not found", code="sla_policy_version_not_found"
        )
    if constraint == "fk_org_default_sla_policy":
        return ConflictError(
            "SLA policy is the organization default",
            code="sla_policy_is_default",
        )
    if constraint == "fk_findings_sla_policy":
        return ConflictError(
            "SLA policy is referenced by findings",
            code="sla_policy_referenced_by_findings",
        )
    if constraint == "fk_sla_assignment_asset":
        return NotFoundError("Asset not found", code="asset_not_found")
    if constraint == "fk_sla_assignment_policy":
        return ConflictError(
            "SLA policy does not belong to this organization",
            code="sla_cross_tenant_assignment",
        )
    if constraint == "uq_sla_assignment_asset":
        return ConflictError(
            "SLA policy assignment already exists",
            code="sla_assignment_conflict",
        )
    if "immutable" in message.lower():
        return ConflictError(
            "Published SLA policy versions are immutable",
            code="sla_version_published_immutable",
        )
    return ConflictError(
        "SLA policy operation conflicts with existing data",
        code="sla_conflict",
    )


@contextmanager
def _db_write(db: Session) -> Iterator[None]:
    """Commit the mutation + its audit row, mapping DB failures to 4xx."""
    try:
        yield
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise _map_integrity_error(exc) from exc


def _set_etag(response: Response, edit_version: int) -> None:
    response.headers["ETag"] = f'"{edit_version}"'


def _rule_payload(rule: SlaPolicyRule) -> dict[str, Any]:
    return {
        "id": rule.id,
        "rule_key": rule.rule_key,
        "priority": rule.priority,
        "is_enabled": rule.is_enabled,
        "duration_days": rule.duration_days,
        "conditions": rule.conditions,
    }


def _version_payload(version: SlaPolicyVersion) -> dict[str, Any]:
    return {
        "id": version.id,
        "policy_id": version.policy_id,
        "version_number": version.version_number,
        "status": version.status,
        "edit_version": version.edit_version,
        "notes": version.notes,
        "published_at": version.published_at,
        "created_at": version.created_at,
    }


def _version_detail(db: Session, version: SlaPolicyVersion) -> dict[str, Any]:
    data = _version_payload(version)
    data["rules"] = [_rule_payload(rule) for rule in _rules_for_version(db, version)]
    return data


def _policy_extras(
    db: Session, organization_id: int, policies: list[SlaPolicy]
) -> dict[int, dict[str, Any]]:
    """Compute list/detail badges with a constant number of grouped queries.

    Returns ``is_default`` (from the org pointer), ``archived``,
    ``active_version_number``, ``has_draft`` and ``assignment_count`` per
    policy. Never issues one query per policy.
    """
    if not policies:
        return {}
    ids = [policy.id for policy in policies]

    organization = db.get(Organization, organization_id)
    default_id = (
        organization.default_sla_policy_id if organization is not None else None
    )

    active_ids = {
        policy.active_version_id
        for policy in policies
        if policy.active_version_id is not None
    }
    active_numbers: dict[int, int] = {}
    if active_ids:
        active_numbers = {
            row[0]: row[1]
            for row in db.query(
                SlaPolicyVersion.id, SlaPolicyVersion.version_number
            )
            .filter(SlaPolicyVersion.id.in_(active_ids))
            .all()
        }

    draft_policy_ids = {
        row[0]
        for row in db.query(SlaPolicyVersion.policy_id)
        .filter(
            SlaPolicyVersion.policy_id.in_(ids),
            SlaPolicyVersion.status == _DRAFT,
        )
        .distinct()
        .all()
    }

    assignment_counts = {
        row[0]: int(row[1])
        for row in db.query(
            SlaPolicyAssignment.policy_id, func.count(SlaPolicyAssignment.id)
        )
        .filter(
            SlaPolicyAssignment.organization_id == organization_id,
            SlaPolicyAssignment.policy_id.in_(ids),
        )
        .group_by(SlaPolicyAssignment.policy_id)
        .all()
    }

    return {
        policy.id: {
            "is_default": policy.id == default_id,
            "archived": policy.archived_at is not None,
            "active_version_number": active_numbers.get(
                policy.active_version_id
            ),
            "has_draft": policy.id in draft_policy_ids,
            "assignment_count": assignment_counts.get(policy.id, 0),
        }
        for policy in policies
    }


def _policy_payload(
    db: Session,
    policy: SlaPolicy,
    extras: dict[int, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if extras is None:
        extras = _policy_extras(db, policy.organization_id, [policy])
    return {
        "id": policy.id,
        "organization_id": policy.organization_id,
        "name": policy.name,
        "description": policy.description,
        "active_version_id": policy.active_version_id,
        "archived_at": policy.archived_at,
        "created_at": policy.created_at,
        "updated_at": policy.updated_at,
        **extras.get(policy.id, {}),
    }


def _policy_detail(db: Session, policy: SlaPolicy) -> dict[str, Any]:
    versions = (
        db.query(SlaPolicyVersion)
        .filter(SlaPolicyVersion.policy_id == policy.id)
        .order_by(SlaPolicyVersion.version_number.desc())
        .all()
    )
    data = _policy_payload(db, policy)
    data["versions"] = [_version_payload(version) for version in versions]
    return data


def _assert_draft(version: SlaPolicyVersion) -> None:
    if version.status != _DRAFT:
        raise ConflictError(
            "Published SLA policy versions are immutable",
            code="sla_version_published_immutable",
        )


def _assert_not_archived(policy: SlaPolicy) -> None:
    if policy.archived_at is not None:
        raise ConflictError(
            "Archived SLA policies cannot be edited", code="sla_policy_archived"
        )


def _load_draft_for_write(
    db: Session,
    principal: Principal,
    policy_id: int,
    version_id: int,
    if_match: str | None,
) -> tuple[SlaPolicy, SlaPolicyVersion]:
    """Lock policy then version, enforce draft state and ``If-Match``."""
    policy = _get_policy(db, principal, policy_id, for_update=True)
    _assert_not_archived(policy)
    version = _get_version(db, policy, version_id, for_update=True)
    _assert_draft(version)
    _require_if_match(version, if_match)
    return policy, version


def _name_conflict(
    db: Session, principal: Principal, name: str, *, exclude_id: int | None = None
) -> None:
    query = db.query(SlaPolicy.id).filter(
        SlaPolicy.organization_id == principal.organization_id,
        SlaPolicy.archived_at.is_(None),
        func.lower(func.btrim(SlaPolicy.name)) == name.lower(),
    )
    if exclude_id is not None:
        query = query.filter(SlaPolicy.id != exclude_id)
    if query.first() is not None:
        raise ConflictError(
            "An SLA policy with this name already exists",
            code="sla_policy_name_conflict",
        )


def _replace_rules(
    db: Session,
    version: SlaPolicyVersion,
    validated: list[tuple[SlaRuleInput, UUID, dict[str, Any]]],
) -> None:
    existing = _rules_for_version(db, version)
    existing_by_key = {rule.rule_key: rule for rule in existing}
    keep_keys: set[UUID] = set()

    for rule_in, key, conditions in validated:
        keep_keys.add(key)
        if key in existing_by_key:
            rule = existing_by_key[key]
            rule.priority = rule_in.priority
            rule.is_enabled = rule_in.is_enabled
            rule.duration_days = rule_in.duration_days
            rule.conditions = conditions
        else:
            db.add(
                SlaPolicyRule(
                    policy_version_id=version.id,
                    rule_key=key,
                    priority=rule_in.priority,
                    is_enabled=rule_in.is_enabled,
                    duration_days=rule_in.duration_days,
                    conditions=conditions,
                )
            )

    for rule in existing:
        if rule.rule_key not in keep_keys:
            db.delete(rule)


# ── policy CRUD ─────────────────────────────────────────────────────────────


@router.get("", response_model=list[SlaPolicyResponse])
async def list_sla_policies(
    include_archived: bool = False,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_READ_DEP),
):
    query = db.query(SlaPolicy).filter(
        SlaPolicy.organization_id == principal.organization_id
    )
    if not include_archived:
        query = query.filter(SlaPolicy.archived_at.is_(None))
    policies = query.order_by(
        SlaPolicy.created_at.desc(), SlaPolicy.id.desc()
    ).all()
    extras = _policy_extras(db, principal.organization_id, policies)
    return [_policy_payload(db, policy, extras) for policy in policies]


@router.post(
    "",
    response_model=SlaPolicyCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_sla_policy(
    request: Request,
    data: SlaPolicyCreate,
    response: Response,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    name = _clean_name(data.name)
    _name_conflict(db, principal, name)

    with _db_write(db):
        policy = SlaPolicy(
            organization_id=principal.organization_id,
            name=name,
            description=data.description,
            created_by=principal.user.id,
        )
        db.add(policy)
        db.flush()

        draft = SlaPolicyVersion(
            policy_id=policy.id,
            version_number=1,
            status=_DRAFT,
            edit_version=1,
            created_by=principal.user.id,
        )
        db.add(draft)
        db.flush()

        record_audit(
            db,
            organization_id=principal.organization_id,
            actor=principal.user.username,
            action="sla_policy.created",
            details={
                "policy_id": policy.id,
                "version_id": draft.id,
                "name": policy.name,
            },
            request=request,
        )

    db.refresh(policy)
    db.refresh(draft)
    _set_etag(response, draft.edit_version)
    return {
        "policy": _policy_payload(db, policy),
        "draft": _version_payload(draft),
    }


@router.get("/{policy_id}", response_model=SlaPolicyDetailResponse)
async def get_sla_policy(
    policy_id: int,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_READ_DEP),
):
    policy = _get_policy(db, principal, policy_id)
    return _policy_detail(db, policy)


@router.patch("/{policy_id}", response_model=SlaPolicyResponse)
async def update_sla_policy(
    policy_id: int,
    data: SlaPolicyUpdate,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    policy = _get_policy(db, principal, policy_id, for_update=True)
    _assert_not_archived(policy)

    updates = data.model_dump(exclude_unset=True)
    if "name" in updates:
        if updates["name"] is None:
            raise ValidationError(
                "Policy name must not be null", code="sla_invalid_policy_name"
            )
        name = _clean_name(updates["name"])
        _name_conflict(db, principal, name, exclude_id=policy.id)
        policy.name = name
    if "description" in updates:
        policy.description = updates["description"]

    with _db_write(db):
        record_audit(
            db,
            organization_id=principal.organization_id,
            actor=principal.user.username,
            action="sla_policy.updated",
            details={"policy_id": policy.id, "fields": sorted(updates)},
            request=request,
        )

    db.refresh(policy)
    return _policy_payload(db, policy)


@router.post("/{policy_id}/archive", response_model=SlaPolicyResponse)
async def archive_sla_policy(
    policy_id: int,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    policy = _get_policy(db, principal, policy_id, for_update=True)
    if policy.archived_at is not None:
        raise ConflictError(
            "SLA policy is already archived", code="sla_policy_already_archived"
        )

    org = db.get(Organization, principal.organization_id)
    if org is not None and org.default_sla_policy_id == policy.id:
        raise ConflictError(
            "The organization default SLA policy cannot be archived",
            code="sla_policy_is_default",
        )
    referenced = (
        db.query(Finding.id)
        .filter(
            Finding.organization_id == principal.organization_id,
            Finding.sla_policy_id == policy.id,
        )
        .first()
    )
    if referenced is not None:
        raise ConflictError(
            "SLA policy is referenced by findings",
            code="sla_policy_referenced_by_findings",
        )
    assigned = (
        db.query(SlaPolicyAssignment.id)
        .filter(
            SlaPolicyAssignment.organization_id == principal.organization_id,
            SlaPolicyAssignment.policy_id == policy.id,
        )
        .first()
    )
    if assigned is not None:
        raise ConflictError(
            "SLA policy is assigned to assets", code="sla_policy_in_use"
        )

    policy.archived_at = _now()
    with _db_write(db):
        record_audit(
            db,
            organization_id=principal.organization_id,
            actor=principal.user.username,
            action="sla_policy.archived",
            details={"policy_id": policy.id},
            request=request,
        )

    db.refresh(policy)
    return _policy_payload(db, policy)


# ── versions ────────────────────────────────────────────────────────────────


@router.post(
    "/{policy_id}/versions",
    response_model=SlaPolicyVersionDetailResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_sla_policy_version(
    policy_id: int,
    data: SlaVersionCreate,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    policy = _get_policy(db, principal, policy_id, for_update=True)
    _assert_not_archived(policy)

    existing_draft = (
        db.query(SlaPolicyVersion)
        .filter(
            SlaPolicyVersion.policy_id == policy.id,
            SlaPolicyVersion.status == _DRAFT,
        )
        .first()
    )
    if existing_draft is not None:
        raise ConflictError(
            "SLA policy already has a draft version",
            code="sla_version_conflict",
        )

    source: SlaPolicyVersion | None = None
    if data.from_version_id is not None:
        source = _get_version(db, policy, data.from_version_id)
    elif policy.active_version_id is not None:
        source = _get_version(db, policy, policy.active_version_id)
    else:
        source = (
            db.query(SlaPolicyVersion)
            .filter(
                SlaPolicyVersion.policy_id == policy.id,
                SlaPolicyVersion.status == _PUBLISHED,
            )
            .order_by(SlaPolicyVersion.version_number.desc())
            .first()
        )

    highest = (
        db.query(func.max(SlaPolicyVersion.version_number))
        .filter(SlaPolicyVersion.policy_id == policy.id)
        .scalar()
        or 0
    )

    with _db_write(db):
        version = SlaPolicyVersion(
            policy_id=policy.id,
            version_number=highest + 1,
            status=_DRAFT,
            edit_version=1,
            notes=data.notes,
            created_by=principal.user.id,
        )
        db.add(version)
        db.flush()

        if source is not None:
            for rule in _rules_for_version(db, source):
                db.add(
                    SlaPolicyRule(
                        policy_version_id=version.id,
                        rule_key=rule.rule_key,
                        priority=rule.priority,
                        is_enabled=rule.is_enabled,
                        duration_days=rule.duration_days,
                        conditions=dict(rule.conditions),
                    )
                )

        record_audit(
            db,
            organization_id=principal.organization_id,
            actor=principal.user.username,
            action="sla_policy.version_created",
            details={
                "policy_id": policy.id,
                "version_id": version.id,
                "version_number": version.version_number,
                "from_version_id": source.id if source is not None else None,
            },
            request=request,
        )

    db.refresh(version)
    _set_etag(response, version.edit_version)
    return _version_detail(db, version)


@router.get(
    "/{policy_id}/versions",
    response_model=list[SlaPolicyVersionResponse],
)
async def list_sla_policy_versions(
    policy_id: int,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_READ_DEP),
):
    policy = _get_policy(db, principal, policy_id)
    versions = (
        db.query(SlaPolicyVersion)
        .filter(SlaPolicyVersion.policy_id == policy.id)
        .order_by(SlaPolicyVersion.version_number.desc())
        .all()
    )
    return [_version_payload(version) for version in versions]


@router.get(
    "/{policy_id}/versions/{version_id}",
    response_model=SlaPolicyVersionDetailResponse,
)
async def get_sla_policy_version(
    policy_id: int,
    version_id: int,
    response: Response,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_READ_DEP),
):
    policy = _get_policy(db, principal, policy_id)
    version = _get_version(db, policy, version_id)
    if version.status == _DRAFT:
        _set_etag(response, version.edit_version)
    return _version_detail(db, version)


@router.patch(
    "/{policy_id}/versions/{version_id}",
    response_model=SlaPolicyVersionDetailResponse,
)
async def update_sla_policy_version(
    policy_id: int,
    version_id: int,
    data: SlaVersionUpdate,
    request: Request,
    response: Response,
    if_match: str | None = Header(None, alias="If-Match"),
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    _policy, version = _load_draft_for_write(
        db, principal, policy_id, version_id, if_match
    )

    with _db_write(db):
        version.notes = data.notes
        version.edit_version += 1
        record_audit(
            db,
            organization_id=principal.organization_id,
            actor=principal.user.username,
            action="sla_policy.version_updated",
            details={
                "policy_id": policy_id,
                "version_id": version.id,
                "edit_version": version.edit_version,
            },
            request=request,
        )

    db.refresh(version)
    _set_etag(response, version.edit_version)
    return _version_detail(db, version)


# ── rules ───────────────────────────────────────────────────────────────────


@router.put(
    "/{policy_id}/versions/{version_id}/rules",
    response_model=SlaPolicyVersionDetailResponse,
)
async def put_sla_policy_rules(
    policy_id: int,
    version_id: int,
    data: SlaRulesPutRequest,
    request: Request,
    response: Response,
    if_match: str | None = Header(None, alias="If-Match"),
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    _policy, version = _load_draft_for_write(
        db, principal, policy_id, version_id, if_match
    )
    validated = _validate_rule_inputs(data.rules)

    with _db_write(db):
        db.execute(text("SET CONSTRAINTS uq_sla_rules_priority DEFERRED"))
        _replace_rules(db, version, validated)
        version.edit_version += 1
        record_audit(
            db,
            organization_id=principal.organization_id,
            actor=principal.user.username,
            action="sla_policy.rules_updated",
            details={
                "policy_id": policy_id,
                "version_id": version.id,
                "rule_count": len(validated),
            },
            request=request,
        )

    db.refresh(version)
    _set_etag(response, version.edit_version)
    return _version_detail(db, version)


@router.delete(
    "/{policy_id}/versions/{version_id}/rules/{rule_id}",
    response_model=SlaPolicyVersionDetailResponse,
)
async def delete_sla_policy_rule(
    policy_id: int,
    version_id: int,
    rule_id: int,
    request: Request,
    response: Response,
    if_match: str | None = Header(None, alias="If-Match"),
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    _policy, version = _load_draft_for_write(
        db, principal, policy_id, version_id, if_match
    )
    rule = _get_rule(db, version, rule_id)

    with _db_write(db):
        db.delete(rule)
        version.edit_version += 1
        record_audit(
            db,
            organization_id=principal.organization_id,
            actor=principal.user.username,
            action="sla_policy.rule_deleted",
            details={
                "policy_id": policy_id,
                "version_id": version.id,
                "rule_id": rule_id,
            },
            request=request,
        )

    db.refresh(version)
    _set_etag(response, version.edit_version)
    return _version_detail(db, version)


@router.put(
    "/{policy_id}/versions/{version_id}/rules:reorder",
    response_model=SlaPolicyVersionDetailResponse,
)
async def reorder_sla_policy_rules(
    policy_id: int,
    version_id: int,
    data: SlaReorderRequest,
    request: Request,
    response: Response,
    if_match: str | None = Header(None, alias="If-Match"),
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    _policy, version = _load_draft_for_write(
        db, principal, policy_id, version_id, if_match
    )
    rules = _rules_for_version(db, version)
    by_id = {rule.id: rule for rule in rules}
    ordered_ids = data.ordered_rule_ids

    if len(ordered_ids) != len(set(ordered_ids)):
        raise ValidationError(
            "ordered_rule_ids must not contain duplicates",
            code="sla_invalid_reorder",
        )
    if set(ordered_ids) != set(by_id):
        raise ValidationError(
            "ordered_rule_ids must be an exact permutation of the draft's rules",
            code="sla_invalid_reorder",
        )

    with _db_write(db):
        db.execute(text("SET CONSTRAINTS uq_sla_rules_priority DEFERRED"))
        for index, rule_id in enumerate(ordered_ids):
            by_id[rule_id].priority = (index + 1) * 10
        version.edit_version += 1
        record_audit(
            db,
            organization_id=principal.organization_id,
            actor=principal.user.username,
            action="sla_policy.rules_reordered",
            details={
                "policy_id": policy_id,
                "version_id": version.id,
                "rule_count": len(ordered_ids),
            },
            request=request,
        )

    db.refresh(version)
    _set_etag(response, version.edit_version)
    return _version_detail(db, version)


@router.post(
    "/{policy_id}/versions/{version_id}/publish",
    response_model=SlaPolicyVersionDetailResponse,
)
async def publish_sla_policy_version(
    policy_id: int,
    version_id: int,
    request: Request,
    response: Response,
    if_match: str | None = Header(None, alias="If-Match"),
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    _policy, version = _load_draft_for_write(
        db, principal, policy_id, version_id, if_match
    )
    rules = _rules_for_version(db, version)
    enabled = [rule for rule in rules if rule.is_enabled]
    if not enabled:
        raise ValidationError(
            "A version needs at least one enabled rule before publishing",
            code="sla_no_rules",
        )

    seen_priorities: set[int] = set()
    for rule in rules:
        _validated_conditions(rule.conditions)
        if rule.priority in seen_priorities:
            raise ConflictError(
                "Duplicate rule priority", code="sla_priority_duplicate"
            )
        seen_priorities.add(rule.priority)
        if rule.priority < 0 or not (1 <= rule.duration_days <= 3650):
            raise ValidationError("Invalid SLA rule value", code="sla_invalid_rule")

    with _db_write(db):
        version.status = _PUBLISHED
        version.published_at = _now()
        version.edit_version += 1
        record_audit(
            db,
            organization_id=principal.organization_id,
            actor=principal.user.username,
            action="sla_policy.version_published",
            details={
                "policy_id": policy_id,
                "version_id": version.id,
                "version_number": version.version_number,
                "rule_count": len(enabled),
            },
            request=request,
        )

    db.refresh(version)
    _set_etag(response, version.edit_version)
    return _version_detail(db, version)


# ── activation ──────────────────────────────────────────────────────────────


@router.post("/{policy_id}/activate", response_model=SlaPolicyResponse)
async def activate_sla_policy_version(
    policy_id: int,
    data: SlaActivateRequest,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    policy = _get_policy(db, principal, policy_id, for_update=True)
    _assert_not_archived(policy)
    version = _get_org_version(
        db, principal, data.version_id, for_update=True
    )
    if version.policy_id != policy.id:
        raise ConflictError(
            "Version belongs to a different policy", code="sla_wrong_policy"
        )
    if version.status != _PUBLISHED:
        raise ConflictError(
            "Only published versions can be activated", code="sla_not_published"
        )

    previous_id = policy.active_version_id
    rollback = False
    if previous_id is not None and previous_id != version.id:
        previous = db.get(SlaPolicyVersion, previous_id)
        if (
            previous is not None
            and version.version_number < previous.version_number
        ):
            rollback = True

    with _db_write(db):
        policy.active_version_id = version.id
        record_audit(
            db,
            organization_id=principal.organization_id,
            actor=principal.user.username,
            action="sla_policy.activated",
            details={
                "policy_id": policy.id,
                "version_id": version.id,
                "previous_version_id": previous_id,
                "rollback": rollback,
            },
            request=request,
        )

    db.refresh(policy)
    return _policy_payload(db, policy)


@router.post("/{policy_id}/deactivate", response_model=SlaPolicyResponse)
async def deactivate_sla_policy(
    policy_id: int,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    policy = _get_policy(db, principal, policy_id, for_update=True)
    _assert_not_archived(policy)

    org = db.get(Organization, principal.organization_id)
    if org is not None and org.default_sla_policy_id == policy.id:
        raise ConflictError(
            "The organization default SLA policy cannot be deactivated",
            code="sla_policy_is_default",
        )
    assigned = (
        db.query(SlaPolicyAssignment.id)
        .filter(
            SlaPolicyAssignment.organization_id == principal.organization_id,
            SlaPolicyAssignment.policy_id == policy.id,
        )
        .first()
    )
    if assigned is not None:
        raise ConflictError(
            "SLA policy is assigned to assets", code="sla_policy_in_use"
        )
    if policy.active_version_id is None:
        raise ConflictError(
            "SLA policy has no active version", code="sla_policy_not_active"
        )

    previous_id = policy.active_version_id
    with _db_write(db):
        policy.active_version_id = None
        record_audit(
            db,
            organization_id=principal.organization_id,
            actor=principal.user.username,
            action="sla_policy.deactivated",
            details={
                "policy_id": policy.id,
                "previous_version_id": previous_id,
            },
            request=request,
        )

    db.refresh(policy)
    return _policy_payload(db, policy)


# ── organization default + asset assignment (Slice 4) ───────────────────────


def _assert_usable_policy(
    db: Session, policy: SlaPolicy
) -> SlaPolicyVersion:
    """Refuse a policy that the resolver would silently skip.

    The resolver tolerates archived/version-less/unpublished policies by
    falling through, but the API must never create such a pointer in the
    first place. Callers hold the policy row lock so this check cannot race
    an archive/deactivate of the same policy.
    """
    if policy.archived_at is not None:
        raise ConflictError(
            "Archived SLA policies cannot be selected",
            code="sla_not_active",
        )
    if policy.active_version_id is None:
        raise ConflictError(
            "SLA policy has no active version", code="sla_not_active"
        )
    version = (
        db.query(SlaPolicyVersion)
        .filter(
            SlaPolicyVersion.id == policy.active_version_id,
            SlaPolicyVersion.policy_id == policy.id,
        )
        .first()
    )
    if (
        version is None
        or version.status != _PUBLISHED
        or version.published_at is None
    ):
        raise ConflictError(
            "SLA policy active version is not published",
            code="sla_not_active",
        )
    return version


def _default_response(organization: Organization) -> dict[str, Any]:
    return {
        "organization_id": organization.id,
        "default_sla_policy_id": organization.default_sla_policy_id,
    }


@default_router.put(
    "/sla-default-policy", response_model=SlaDefaultPolicyResponse
)
async def set_default_sla_policy(
    request: Request,
    data: SlaDefaultPolicyRequest,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    """Atomically point the organization at a usable, org-owned policy.

    Locks the organization row first and the policy row second (fixed order),
    then re-checks eligibility. Re-setting the current default is a 200 no-op.
    Applies to findings evaluated afterwards only; no finding row is touched.
    """
    organization = (
        db.query(Organization)
        .filter(Organization.id == principal.organization_id)
        .with_for_update()
        .first()
    )
    if organization is None:
        raise NotFoundError(
            "Organization not found", code="organization_not_found"
        )

    policy = (
        db.query(SlaPolicy)
        .filter(
            SlaPolicy.id == data.policy_id,
            SlaPolicy.organization_id == principal.organization_id,
        )
        .with_for_update()
        .first()
    )
    if policy is None:
        raise NotFoundError(
            "SLA policy not found", code="sla_policy_not_found"
        )

    _assert_usable_policy(db, policy)

    previous_id = organization.default_sla_policy_id
    if previous_id == policy.id:
        # Release the row locks; nothing changed.
        db.commit()
        return _default_response(organization)

    with _db_write(db):
        organization.default_sla_policy_id = policy.id
        record_audit(
            db,
            organization_id=principal.organization_id,
            actor=principal.user.username,
            action="sla_policy.default_changed",
            details={
                "policy_id": policy.id,
                "previous_policy_id": previous_id,
            },
            request=request,
        )

    db.refresh(organization)
    return _default_response(organization)


@asset_router.put(
    "/{asset_id}/sla-policy", response_model=SlaAssignmentResponse
)
async def assign_asset_sla_policy(
    asset_id: int,
    request: Request,
    data: SlaAssignmentRequest,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    """Assign (or replace) an asset's SLA policy.

    Locks the asset row, then the policy row, then re-checks eligibility so an
    assignment can never land on a policy that is archived or deactivated
    concurrently. Re-assigning the same policy is a 200 no-op.
    """
    asset = (
        db.query(Asset)
        .filter(
            Asset.id == asset_id,
            Asset.organization_id == principal.organization_id,
        )
        .with_for_update()
        .first()
    )
    if asset is None:
        raise NotFoundError("Asset not found", code="asset_not_found")

    policy = (
        db.query(SlaPolicy)
        .filter(
            SlaPolicy.id == data.policy_id,
            SlaPolicy.organization_id == principal.organization_id,
        )
        .with_for_update()
        .first()
    )
    if policy is None:
        raise ConflictError(
            "SLA policy does not belong to this organization",
            code="sla_cross_tenant_assignment",
        )

    _assert_usable_policy(db, policy)

    assignment = (
        db.query(SlaPolicyAssignment)
        .filter(
            SlaPolicyAssignment.organization_id == principal.organization_id,
            SlaPolicyAssignment.asset_id == asset.id,
        )
        .with_for_update()
        .first()
    )
    previous_id = assignment.policy_id if assignment is not None else None
    if assignment is not None and previous_id == policy.id:
        db.commit()
        return {"asset_id": asset.id, "policy_id": policy.id}

    with _db_write(db):
        if assignment is None:
            assignment = SlaPolicyAssignment(
                organization_id=principal.organization_id,
                asset_id=asset.id,
                policy_id=policy.id,
                created_by=principal.user.id,
            )
            db.add(assignment)
        else:
            assignment.policy_id = policy.id
        record_audit(
            db,
            organization_id=principal.organization_id,
            actor=principal.user.username,
            action="sla_policy.assigned",
            details={
                "asset_id": asset.id,
                "policy_id": policy.id,
                "previous_policy_id": previous_id,
            },
            request=request,
        )

    db.refresh(assignment)
    return {"asset_id": assignment.asset_id, "policy_id": assignment.policy_id}


@asset_router.delete(
    "/{asset_id}/sla-policy", status_code=status.HTTP_204_NO_CONTENT
)
async def unassign_asset_sla_policy(
    asset_id: int,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(_WRITE_DEP),
    _stepup: None = Depends(_STEPUP_DEP),
):
    """Remove an asset's SLA override; idempotent 204.

    Returns 404 for an asset outside the caller's organization. A missing
    assignment is a successful no-op so callers can retry safely.
    """
    asset = (
        db.query(Asset)
        .filter(
            Asset.id == asset_id,
            Asset.organization_id == principal.organization_id,
        )
        .with_for_update()
        .first()
    )
    if asset is None:
        raise NotFoundError("Asset not found", code="asset_not_found")

    assignment = (
        db.query(SlaPolicyAssignment)
        .filter(
            SlaPolicyAssignment.organization_id == principal.organization_id,
            SlaPolicyAssignment.asset_id == asset.id,
        )
        .with_for_update()
        .first()
    )
    if assignment is None:
        db.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    previous_id = assignment.policy_id
    with _db_write(db):
        db.delete(assignment)
        record_audit(
            db,
            organization_id=principal.organization_id,
            actor=principal.user.username,
            action="sla_policy.unassigned",
            details={
                "asset_id": asset.id,
                "policy_id": previous_id,
            },
            request=request,
        )

    return Response(status_code=status.HTTP_204_NO_CONTENT)
