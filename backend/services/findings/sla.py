"""Pure SLA evaluation engine and database-backed policy resolver.

Phase 4b.5, Slice 3.

The evaluator (``evaluate`` / ``evaluate_finding``) is pure: it takes a frozen
``SlaBundle`` snapshot, plain finding attributes and an anchor, and returns a
frozen ``SlaEvaluation``. It performs no I/O and never mutates a finding.

The resolver (``resolve_for_org`` / ``resolve_for_asset`` /
``resolve_for_assets``) is the only place that reads the database. It pins the
active policy version and its rules into in-memory dataclasses so a caller can
evaluate many findings against one immutable snapshot without versions mixing
mid-run.

Precedence: asset assignment > organization default > built-in constants.
Every query is scoped to the caller's ``organization_id``; another tenant's
policies or assignments are never read.
"""

from __future__ import annotations

import copy
import json
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
from uuid import UUID

from sqlalchemy.orm import Session

from models import (
    Asset,
    Organization,
    SlaPolicy,
    SlaPolicyAssignment,
    SlaPolicyRule,
    SlaPolicyVersion,
)
from models.alert_integration import AlertSeverity
from services.alerts.alerting_service import SEVERITY_ORDER
from services.findings.sla_config import (
    ALLOWED_CONDITION_FIELDS,
    ALLOWED_CONDITION_OPERATORS,
    FALLBACK_SLA_RULES,
    SCHEMA_VERSION,
    SLA_CATEGORIES,
    SLA_DUE_SOON_HOURS,
    SLA_SEVERITIES,
    validate_conditions,
)
from services.findings.status_filters import ACTIONABLE_STATUSES

logger = logging.getLogger(__name__)

AnchorSource = Literal[
    "first_seen_at",
    "created_at",
    "evaluated_at",
    "reopen",
    "severity_change",
]

RESOLUTION_ASSET_ASSIGNMENT = "asset_assignment"
RESOLUTION_ORG_DEFAULT = "org_default"
RESOLUTION_FALLBACK_CONSTANTS = "fallback_constants"

#: Single FindingEvent type used to record an SLA clock change. The table has
#: no CHECK/enum constraint on ``event_type`` (Slice 5), so this reuses the
#: existing text column instead of introducing a schema change.
SLA_CHANGE_EVENT_TYPE = "sla_change"

_PUBLISHED = "published"


# ── immutable pinned bundle ─────────────────────────────────────────────────


@dataclass(frozen=True)
class PinnedRule:
    """One rule copied out of the database (or synthesized for the fallback)."""

    id: int | None
    rule_key: UUID | None
    priority: int
    is_enabled: bool
    duration_days: int
    conditions: Mapping[str, Any]


@dataclass(frozen=True)
class PinnedVersion:
    id: int
    policy_id: int
    version_number: int
    status: str
    published_at: datetime | None


@dataclass(frozen=True)
class PinnedPolicy:
    id: int
    organization_id: int
    name: str
    active_version_id: int | None


@dataclass(frozen=True)
class SlaBundle:
    """A frozen policy snapshot; safe to reuse across many findings."""

    resolution_source: str
    policy: PinnedPolicy | None
    version: PinnedVersion | None
    rules: tuple[PinnedRule, ...]


@dataclass(frozen=True)
class SlaEvaluation:
    """The decision for one finding, plus everything needed to reproduce it."""

    schema_version: int
    matched: bool
    evaluated_severity: str | None
    evaluated_category: str | None
    policy_id: int | None
    policy_version_id: int | None
    version_number: int | None
    rule_id: int | None
    rule_key: UUID | None
    rule_priority: int | None
    duration_days: int | None
    conditions: Mapping[str, Any] | None
    anchor: datetime
    anchor_source: str
    due_at: datetime | None
    resolution_source: str
    evaluated_at: datetime

    def to_snapshot(self) -> dict[str, Any]:
        """Return the JSON-serializable ``findings.sla_evaluation`` payload."""
        return {
            "schema_version": self.schema_version,
            "matched": self.matched,
            "evaluated": {
                "severity": self.evaluated_severity,
                "category": self.evaluated_category,
            },
            "policy_id": self.policy_id,
            "policy_version_id": self.policy_version_id,
            "version_number": self.version_number,
            "rule_id": self.rule_id,
            "rule_key": str(self.rule_key) if self.rule_key is not None else None,
            "rule_priority": self.rule_priority,
            "duration_days": self.duration_days,
            "conditions": (
                dict(self.conditions) if self.conditions is not None else None
            ),
            "anchor": self.anchor.isoformat(),
            "anchor_source": self.anchor_source,
            "due_at": self.due_at.isoformat() if self.due_at is not None else None,
            "resolution_source": self.resolution_source,
            "evaluated_at": self.evaluated_at.isoformat(),
        }


@dataclass(frozen=True)
class SlaClockChange:
    """The SLA column patch produced by a reopen or a severity escalation.

    ``patch`` may be applied directly to a :class:`Finding` (or merged into an
    ``ON CONFLICT`` update set); it never contains ``sla_alerted_at`` except
    for reopen, where clearing it is part of the contract.
    """

    patch: Mapping[str, Any]
    reason: str
    old_due_at: datetime | None
    new_due_at: datetime | None
    old_policy_id: int | None
    new_policy_id: int | None
    old_policy_version_id: int | None
    new_policy_version_id: int | None

    def event_details(self) -> dict[str, Any]:
        """A clock-change payload safe to persist in ``FindingEvent``."""

        def _iso(value: datetime | None) -> str | None:
            return value.isoformat() if value is not None else None

        return {
            "reason": self.reason,
            "old_due_date": _iso(self.old_due_at),
            "new_due_date": _iso(self.new_due_at),
            "old_sla_policy_id": self.old_policy_id,
            "new_sla_policy_id": self.new_policy_id,
            "old_sla_policy_version_id": self.old_policy_version_id,
            "new_sla_policy_version_id": self.new_policy_version_id,
        }


def sla_event_comment(change: SlaClockChange) -> str:
    """Serialise a clock change for ``FindingEvent.comment`` (stable keys)."""
    return json.dumps(change.event_details(), sort_keys=True)


# ── pure evaluator ──────────────────────────────────────────────────────────


def _ensure_utc(value: datetime) -> datetime:
    """Treat naive datetimes as UTC; normalize aware ones to UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def resolve_anchor(
    first_seen_at: datetime | None,
    created_at: datetime | None,
    now: datetime,
) -> tuple[datetime, AnchorSource]:
    """COALESCE(first_seen_at, created_at, now()) with its provenance."""
    if first_seen_at is not None:
        return _ensure_utc(first_seen_at), "first_seen_at"
    if created_at is not None:
        return _ensure_utc(created_at), "created_at"
    return _ensure_utc(now), "evaluated_at"


def eval_condition(
    condition: Mapping[str, Any],
    attributes: Mapping[str, Any],
) -> bool | None:
    """Evaluate one condition to True, False or Unknown (``None``)."""
    if not isinstance(condition, Mapping):
        return None
    field = condition.get("field")
    op = condition.get("op")
    if not isinstance(field, str) or field not in ALLOWED_CONDITION_FIELDS:
        return None
    if not isinstance(op, str) or op not in ALLOWED_CONDITION_OPERATORS:
        return None

    value = attributes.get(field)
    if value is None:
        return None
    allowed = SLA_SEVERITIES if field == "severity" else SLA_CATEGORIES
    if value not in allowed:
        return None

    expected = condition.get("value")
    if op == "eq":
        return value == expected
    if not isinstance(expected, (list, tuple, set, frozenset)):
        return None
    return value in expected


def rule_matches(rule: PinnedRule, attributes: Mapping[str, Any]) -> bool:
    """A rule matches iff every condition is True; Unknown never matches."""
    document = rule.conditions
    if not isinstance(document, Mapping):
        return False
    conditions = document.get("conditions")
    if not isinstance(conditions, list):
        return False
    return all(
        eval_condition(condition, attributes) is True
        for condition in conditions
    )


def _rule_sort_key(rule: PinnedRule) -> tuple[int, str]:
    return (rule.priority, "" if rule.rule_key is None else str(rule.rule_key))


def evaluate(
    bundle: SlaBundle,
    attributes: Mapping[str, Any],
    *,
    anchor: datetime,
    anchor_source: str,
    evaluated_at: datetime | None = None,
) -> SlaEvaluation:
    """Evaluate one finding against a pinned bundle.

    ``attributes`` is the plain mapping ``{"severity": ..., "category": ...}``.
    The first enabled rule (priority ASC, then rule_key ASC) whose conditions
    are all True wins. No match means no SLA (``due_at`` is ``None``).
    """
    when = (
        _ensure_utc(evaluated_at)
        if evaluated_at is not None
        else datetime.now(timezone.utc)
    )
    anchor_utc = _ensure_utc(anchor)
    severity = attributes.get("severity")
    category = attributes.get("category")
    evaluated = {"severity": severity, "category": category}

    matched_rule: PinnedRule | None = None
    for rule in sorted(bundle.rules, key=_rule_sort_key):
        if not rule.is_enabled:
            continue
        if rule_matches(rule, evaluated):
            matched_rule = rule
            break

    policy_id = bundle.policy.id if bundle.policy is not None else None
    version_id = bundle.version.id if bundle.version is not None else None
    version_number = (
        bundle.version.version_number if bundle.version is not None else None
    )

    if matched_rule is None:
        return SlaEvaluation(
            schema_version=SCHEMA_VERSION,
            matched=False,
            evaluated_severity=severity,
            evaluated_category=category,
            policy_id=policy_id,
            policy_version_id=version_id,
            version_number=version_number,
            rule_id=None,
            rule_key=None,
            rule_priority=None,
            duration_days=None,
            conditions=None,
            anchor=anchor_utc,
            anchor_source=anchor_source,
            due_at=None,
            resolution_source=bundle.resolution_source,
            evaluated_at=when,
        )

    due_at = anchor_utc + timedelta(days=matched_rule.duration_days)
    return SlaEvaluation(
        schema_version=SCHEMA_VERSION,
        matched=True,
        evaluated_severity=severity,
        evaluated_category=category,
        policy_id=policy_id,
        policy_version_id=version_id,
        version_number=version_number,
        rule_id=matched_rule.id,
        rule_key=matched_rule.rule_key,
        rule_priority=matched_rule.priority,
        duration_days=matched_rule.duration_days,
        conditions=matched_rule.conditions,
        anchor=anchor_utc,
        anchor_source=anchor_source,
        due_at=due_at,
        resolution_source=bundle.resolution_source,
        evaluated_at=when,
    )


def evaluate_finding(
    bundle: SlaBundle,
    attributes: Mapping[str, Any],
    *,
    first_seen_at: datetime | None,
    created_at: datetime | None,
    evaluated_at: datetime | None = None,
) -> SlaEvaluation:
    """Convenience wrapper that resolves the anchor then evaluates."""
    when = (
        _ensure_utc(evaluated_at)
        if evaluated_at is not None
        else datetime.now(timezone.utc)
    )
    anchor, anchor_source = resolve_anchor(first_seen_at, created_at, when)
    return evaluate(
        bundle,
        attributes,
        anchor=anchor,
        anchor_source=anchor_source,
        evaluated_at=when,
    )


def is_breached(now: datetime, due_date: datetime | None) -> bool:
    """Single source of truth: breached only when ``now`` is strictly later."""
    if due_date is None:
        return False
    return _ensure_utc(now) > _ensure_utc(due_date)


#: Presentation states shared with the frontend. Derived from stored columns
#: only -- never from live policy rows -- so a list render costs no queries.
SLA_STATE_NOT_EVALUATED = "not_evaluated"
SLA_STATE_NO_SLA = "no_sla"
SLA_STATE_INACTIVE = "inactive"
SLA_STATE_OVERDUE = "overdue"
SLA_STATE_DUE_SOON = "due_soon"
SLA_STATE_ON_TRACK = "on_track"

SlaState = Literal[
    "not_evaluated",
    "no_sla",
    "inactive",
    "overdue",
    "due_soon",
    "on_track",
]


def sla_state(
    *,
    due_date: datetime | None,
    sla_evaluated_at: datetime | None,
    status: str | None,
    now: datetime,
) -> SlaState:
    """Classify one finding's SLA state using one request-scoped ``now``.

    Precedence (the more restrictive state wins):

    1. no deadline: ``not_evaluated`` before a snapshot exists, else ``no_sla``
       (a matched-but-no-rule or explicitly unscheduled finding);
    2. non-actionable status (resolved/false_positive/accepted_risk):
       ``inactive`` -- a stored deadline is historical, not "overdue";
    3. past the deadline: ``overdue`` (strict, matches :func:`is_breached`);
    4. within ``SLA_DUE_SOON_HOURS``: ``due_soon``;
    5. otherwise ``on_track``.
    """
    if due_date is None:
        if sla_evaluated_at is None:
            return SLA_STATE_NOT_EVALUATED
        return SLA_STATE_NO_SLA

    if status not in ACTIONABLE_STATUSES:
        return SLA_STATE_INACTIVE

    effective_now = _ensure_utc(now)
    due = _ensure_utc(due_date)
    if is_breached(effective_now, due):
        return SLA_STATE_OVERDUE
    if due <= effective_now + timedelta(hours=SLA_DUE_SOON_HOURS):
        return SLA_STATE_DUE_SOON
    return SLA_STATE_ON_TRACK


def due_at_from_snapshot(snapshot: Mapping[str, Any]) -> datetime | None:
    """Reproduce ``due_at`` from a stored snapshot without policy tables."""
    if not snapshot.get("matched"):
        return None
    duration = snapshot.get("duration_days")
    anchor = snapshot.get("anchor")
    if duration is None or not isinstance(anchor, str):
        return None
    return _ensure_utc(datetime.fromisoformat(anchor)) + timedelta(
        days=int(duration)
    )


# ── lifecycle patches (single source of clock logic) ───────────────────────


def severity_rank(value: str | None) -> int | None:
    """Rank a severity using the repository's existing ordering constant."""
    if value is None:
        return None
    try:
        return SEVERITY_ORDER[AlertSeverity(str(value).lower())]
    except (KeyError, ValueError):
        return None


def assert_bundle_organization(
    bundle: SlaBundle, organization_id: int
) -> None:
    """Refuse to evaluate a finding with another tenant's pinned bundle."""
    policy = bundle.policy
    if policy is not None and policy.organization_id != int(organization_id):
        raise ValueError(
            "SLA bundle belongs to organization "
            f"{policy.organization_id}, not {organization_id}"
        )


def evaluation_columns(evaluation: SlaEvaluation) -> dict[str, Any]:
    """Map an evaluation onto the ``findings`` SLA columns."""
    return {
        "due_date": evaluation.due_at,
        "sla_policy_id": evaluation.policy_id,
        "sla_policy_version_id": evaluation.policy_version_id,
        "sla_rule_id": evaluation.rule_id,
        "sla_rule_key": evaluation.rule_key,
        "sla_evaluated_at": evaluation.evaluated_at,
        "sla_evaluation": evaluation.to_snapshot(),
    }


def apply_reopen(
    bundle: SlaBundle,
    *,
    organization_id: int,
    severity: str | None,
    category: str | None,
    reopened_at: datetime,
    existing_due_at: datetime | None,
    existing_policy_id: int | None,
    existing_policy_version_id: int | None,
) -> SlaClockChange:
    """Restart the clock at ``reopened_at`` with the current bundle.

    Always returns a patch: a policy that yields no rule clears ``due_date``
    and records ``matched=false`` (the documented reopen contract).
    """
    assert_bundle_organization(bundle, organization_id)
    when = _ensure_utc(reopened_at)
    evaluation = evaluate(
        bundle,
        {"severity": severity, "category": category},
        anchor=when,
        anchor_source="reopen",
        evaluated_at=when,
    )
    patch = evaluation_columns(evaluation)
    patch["sla_alerted_at"] = None
    return SlaClockChange(
        patch=patch,
        reason="reopen",
        old_due_at=existing_due_at,
        new_due_at=evaluation.due_at,
        old_policy_id=existing_policy_id,
        new_policy_id=evaluation.policy_id,
        old_policy_version_id=existing_policy_version_id,
        new_policy_version_id=evaluation.policy_version_id,
    )


def apply_severity_change(
    bundle: SlaBundle,
    *,
    organization_id: int,
    old_severity: str | None,
    new_severity: str,
    category: str | None,
    changed_at: datetime,
    existing_due_at: datetime | None,
    existing_policy_id: int | None,
    existing_policy_version_id: int | None,
) -> SlaClockChange | None:
    """Return the escalation patch, or ``None`` when nothing changes.

    Escalation only: ``due = min(existing_due, changed_at + new_duration)``,
    with a NULL existing due meaning "no limit". Downgrades and severities
    without a matching rule leave the deadline and snapshot untouched.
    """
    assert_bundle_organization(bundle, organization_id)
    old_rank = severity_rank(old_severity)
    new_rank = severity_rank(new_severity)
    if old_rank is None or new_rank is None or new_rank <= old_rank:
        return None

    when = _ensure_utc(changed_at)
    evaluation = evaluate(
        bundle,
        {"severity": new_severity, "category": category},
        anchor=when,
        anchor_source="severity_change",
        evaluated_at=when,
    )
    if not evaluation.matched or evaluation.due_at is None:
        return None

    candidate = evaluation.due_at
    if (
        existing_due_at is not None
        and _ensure_utc(existing_due_at) <= candidate
    ):
        # min() keeps the existing (earlier) deadline: nothing changes.
        return None

    return SlaClockChange(
        patch=evaluation_columns(evaluation),
        reason="severity_escalation",
        old_due_at=existing_due_at,
        new_due_at=candidate,
        old_policy_id=existing_policy_id,
        new_policy_id=evaluation.policy_id,
        old_policy_version_id=existing_policy_version_id,
        new_policy_version_id=evaluation.policy_version_id,
    )


# ── constant fallback ───────────────────────────────────────────────────────


def fallback_bundle() -> SlaBundle:
    """Built-in constants: 7/14/30/90, no info rule, no policy/version rows."""
    rules = tuple(
        PinnedRule(
            id=None,
            rule_key=None,
            priority=priority,
            is_enabled=True,
            duration_days=days,
            conditions={
                "schema_version": SCHEMA_VERSION,
                "conditions": [
                    {"field": "severity", "op": "eq", "value": severity}
                ],
            },
        )
        for severity, priority, days in FALLBACK_SLA_RULES
    )
    return SlaBundle(
        resolution_source=RESOLUTION_FALLBACK_CONSTANTS,
        policy=None,
        version=None,
        rules=rules,
    )


# ── database resolver ───────────────────────────────────────────────────────


def _log_policy_skipped(policy_id: int, reason: str) -> None:
    logger.warning(
        "sla_policy_skipped policy_id=%s reason=%s", policy_id, reason
    )


def _pin_rule(rule: SlaPolicyRule) -> PinnedRule | None:
    """Re-validate stored conditions; a malformed rule is logged and dropped."""
    try:
        conditions = validate_conditions(copy.deepcopy(rule.conditions))
    except Exception as exc:  # noqa: BLE001 - malformed data must never crash
        logger.warning(
            "sla_rule_invalid rule_id=%s version_id=%s error=%s",
            rule.id,
            rule.policy_version_id,
            exc,
        )
        return None
    return PinnedRule(
        id=rule.id,
        rule_key=rule.rule_key,
        priority=rule.priority,
        is_enabled=bool(rule.is_enabled),
        duration_days=rule.duration_days,
        conditions=conditions,
    )


def _load_bundles(
    db: Session,
    organization_id: int,
    policy_ids: Iterable[int],
    *,
    resolution_source: str,
) -> dict[int, SlaBundle]:
    """Load valid pinned bundles for the requested org-scoped policy ids.

    A requested policy is skipped (and logged) when it is missing, archived,
    has no active version, or its active version is not published.
    """
    requested = {int(policy_id) for policy_id in policy_ids}
    if not requested:
        return {}

    policies = (
        db.query(SlaPolicy)
        .filter(
            SlaPolicy.organization_id == organization_id,
            SlaPolicy.id.in_(requested),
        )
        .all()
    )
    policies_by_id = {policy.id: policy for policy in policies}
    for missing_id in requested - set(policies_by_id):
        _log_policy_skipped(missing_id, "not_found")

    candidates: dict[int, SlaPolicy] = {}
    for policy in policies:
        if policy.archived_at is not None:
            _log_policy_skipped(policy.id, "archived")
            continue
        if policy.active_version_id is None:
            _log_policy_skipped(policy.id, "no_active_version")
            continue
        candidates[policy.id] = policy
    if not candidates:
        return {}

    versions = (
        db.query(SlaPolicyVersion)
        .filter(
            SlaPolicyVersion.id.in_(
                {policy.active_version_id for policy in candidates.values()}
            ),
            SlaPolicyVersion.policy_id.in_(set(candidates)),
        )
        .all()
    )
    versions_by_id = {version.id: version for version in versions}

    valid: dict[int, SlaPolicyVersion] = {}
    for policy_id, policy in candidates.items():
        version = versions_by_id.get(policy.active_version_id)
        if version is None:
            _log_policy_skipped(policy_id, "active_version_missing")
            continue
        if version.policy_id != policy_id:
            _log_policy_skipped(policy_id, "active_version_wrong_policy")
            continue
        if version.status != _PUBLISHED or version.published_at is None:
            _log_policy_skipped(policy_id, "active_version_not_published")
            continue
        valid[policy_id] = version
    if not valid:
        return {}

    rules = (
        db.query(SlaPolicyRule)
        .filter(
            SlaPolicyRule.policy_version_id.in_(
                {version.id for version in valid.values()}
            )
        )
        .all()
    )
    rules_by_version: dict[int, list[PinnedRule]] = {}
    for rule in rules:
        pinned = _pin_rule(rule)
        if pinned is not None:
            rules_by_version.setdefault(rule.policy_version_id, []).append(pinned)

    bundles: dict[int, SlaBundle] = {}
    for policy_id, version in valid.items():
        policy = policies_by_id[policy_id]
        bundles[policy_id] = SlaBundle(
            resolution_source=resolution_source,
            policy=PinnedPolicy(
                id=policy.id,
                organization_id=policy.organization_id,
                name=policy.name,
                active_version_id=policy.active_version_id,
            ),
            version=PinnedVersion(
                id=version.id,
                policy_id=version.policy_id,
                version_number=version.version_number,
                status=version.status,
                published_at=version.published_at,
            ),
            rules=tuple(
                sorted(
                    rules_by_version.get(version.id, ()),
                    key=_rule_sort_key,
                )
            ),
        )
    return bundles


def resolve_for_org(db: Session, organization_id: int) -> SlaBundle:
    """Resolve the organization default, or the built-in constants."""
    organization = db.get(Organization, organization_id)
    policy_id = (
        organization.default_sla_policy_id
        if organization is not None
        else None
    )
    if policy_id is not None:
        bundles = _load_bundles(
            db,
            organization_id,
            {policy_id},
            resolution_source=RESOLUTION_ORG_DEFAULT,
        )
        bundle = bundles.get(policy_id)
        if bundle is not None:
            return bundle
    logger.warning(
        "sla_policy_missing_default organization_id=%s", organization_id
    )
    return fallback_bundle()


def resolve_for_asset(
    db: Session,
    organization_id: int,
    asset_id: int,
) -> SlaBundle:
    """Resolve one asset's assignment, else its org default, else constants."""
    policy_id = (
        db.query(SlaPolicyAssignment.policy_id)
        .filter(
            SlaPolicyAssignment.organization_id == organization_id,
            SlaPolicyAssignment.asset_id == asset_id,
        )
        .scalar()
    )
    if policy_id is not None:
        bundles = _load_bundles(
            db,
            organization_id,
            {policy_id},
            resolution_source=RESOLUTION_ASSET_ASSIGNMENT,
        )
        bundle = bundles.get(policy_id)
        if bundle is not None:
            return bundle
    return resolve_for_org(db, organization_id)


def resolve_for_assets(
    db: Session,
    organization_id: int,
    asset_ids: Iterable[int] | None = None,
) -> dict[int, SlaBundle]:
    """Bulk resolver: one assignments query, bounded policy/version/rule reads.

    ``asset_ids`` may be omitted to resolve every asset in the organization.
    The returned mapping contains one pinned bundle per requested asset.
    """
    if asset_ids is None:
        wanted = [
            row[0]
            for row in (
                db.query(Asset.id)
                .filter(Asset.organization_id == organization_id)
                .all()
            )
        ]
    else:
        wanted = list(dict.fromkeys(asset_ids))
    if not wanted:
        return {}

    rows = (
        db.query(
            SlaPolicyAssignment.asset_id,
            SlaPolicyAssignment.policy_id,
        )
        .filter(
            SlaPolicyAssignment.organization_id == organization_id,
            SlaPolicyAssignment.asset_id.in_(wanted),
        )
        .all()
    )
    assignment_by_asset = {
        asset_id: policy_id for asset_id, policy_id in rows
    }

    assignment_bundles: dict[int, SlaBundle] = {}
    if assignment_by_asset:
        assignment_bundles = _load_bundles(
            db,
            organization_id,
            set(assignment_by_asset.values()),
            resolution_source=RESOLUTION_ASSET_ASSIGNMENT,
        )

    default_bundle = resolve_for_org(db, organization_id)

    resolved: dict[int, SlaBundle] = {}
    for asset_id in wanted:
        policy_id = assignment_by_asset.get(asset_id)
        bundle = (
            assignment_bundles.get(policy_id)
            if policy_id is not None
            else None
        )
        resolved[asset_id] = (
            bundle if bundle is not None else default_bundle
        )
    return resolved
