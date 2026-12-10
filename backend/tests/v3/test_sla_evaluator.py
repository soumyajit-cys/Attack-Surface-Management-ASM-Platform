"""Phase 4b.5 Slice 3: pure SLA evaluator (no database)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo

import pytest

from services.findings.sla import (
    PinnedRule,
    SlaBundle,
    due_at_from_snapshot,
    eval_condition,
    evaluate,
    evaluate_finding,
    fallback_bundle,
    is_breached,
    resolve_anchor,
    rule_matches,
)

UTC = timezone.utc
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def _rule(
    priority: int,
    *,
    duration: int = 7,
    enabled: bool = True,
    conditions: dict | None = None,
    severity: str | None = None,
    category: str | None = None,
    rule_key: UUID | None = None,
) -> PinnedRule:
    if conditions is None:
        items = []
        if severity is not None:
            items.append({"field": "severity", "op": "eq", "value": severity})
        if category is not None:
            items.append({"field": "category", "op": "eq", "value": category})
        conditions = {"schema_version": 1, "conditions": items}
    return PinnedRule(
        id=priority,
        rule_key=rule_key if rule_key is not None else uuid4(),
        priority=priority,
        is_enabled=enabled,
        duration_days=duration,
        conditions=conditions,
    )


def _bundle(
    rules: list[PinnedRule],
    *,
    source: str = "org_default",
    policy_id: int | None = 1,
    version_id: int | None = 2,
    version_number: int | None = 1,
) -> SlaBundle:
    from services.findings.sla import PinnedPolicy, PinnedVersion

    policy = (
        PinnedPolicy(
            id=policy_id,
            organization_id=10,
            name="Policy",
            active_version_id=version_id,
        )
        if policy_id is not None
        else None
    )
    version = (
        PinnedVersion(
            id=version_id,
            policy_id=policy_id,
            version_number=version_number,
            status="published",
            published_at=NOW,
        )
        if version_id is not None
        else None
    )
    return SlaBundle(
        resolution_source=source,
        policy=policy,
        version=version,
        rules=tuple(rules),
    )


def _eval(bundle: SlaBundle, severity: str | None, category: str | None = None):
    return evaluate(
        bundle,
        {"severity": severity, "category": category},
        anchor=NOW,
        anchor_source="evaluated_at",
        evaluated_at=NOW,
    )


# ── tri-state truth table ───────────────────────────────────────────────────


def test_eq_and_in_tri_state_for_severity_and_category():
    severity_eq = {"field": "severity", "op": "eq", "value": "critical"}
    severity_in = {
        "field": "severity",
        "op": "in",
        "value": ["critical", "high"],
    }
    category_eq = {"field": "category", "op": "eq", "value": "tls"}
    category_in = {
        "field": "category",
        "op": "in",
        "value": ["tls", "general"],
    }

    # severity: True / False / Unknown (NULL or outside the allowlist).
    assert eval_condition(severity_eq, {"severity": "critical"}) is True
    assert eval_condition(severity_eq, {"severity": "high"}) is False
    assert eval_condition(severity_eq, {"severity": None}) is None
    assert eval_condition(severity_eq, {}) is None
    assert eval_condition(severity_eq, {"severity": "urgent"}) is None

    assert eval_condition(severity_in, {"severity": "high"}) is True
    assert eval_condition(severity_in, {"severity": "medium"}) is False
    assert eval_condition(severity_in, {"severity": None}) is None

    # category: NULL is Unknown, not selectable and never matching.
    assert eval_condition(category_eq, {"category": "tls"}) is True
    assert eval_condition(category_eq, {"category": "general"}) is False
    assert eval_condition(category_eq, {"category": None}) is None
    assert eval_condition(category_eq, {}) is None
    assert eval_condition(category_eq, {"category": "exposed_service"}) is None

    assert eval_condition(category_in, {"category": "general"}) is True
    assert eval_condition(category_in, {"category": "vulnerability"}) is False
    assert eval_condition(category_in, {"category": None}) is None


def test_and_truth_table_requires_every_condition_true():
    conditions = {
        "schema_version": 1,
        "conditions": [
            {"field": "severity", "op": "eq", "value": "critical"},
            {"field": "category", "op": "eq", "value": "tls"},
        ],
    }
    rule = _rule(10, conditions=conditions)

    assert rule_matches(rule, {"severity": "critical", "category": "tls"}) is True
    assert rule_matches(rule, {"severity": "critical", "category": "general"}) is False
    assert rule_matches(rule, {"severity": "critical", "category": None}) is False
    assert rule_matches(rule, {"severity": "low", "category": "tls"}) is False
    assert rule_matches(rule, {"severity": None, "category": "tls"}) is False


def test_unknown_condition_never_matches_rule():
    rule = _rule(
        10,
        conditions={"schema_version": 1, "conditions": []},
    )
    # Empty conditions are match-all; an unknown attribute in an explicit
    # category rule must not match even though the other condition is True.
    category_rule = _rule(20, category="tls")
    assert rule_matches(rule, {"severity": "info"}) is True
    assert rule_matches(category_rule, {"severity": "critical", "category": None}) is False


# ── selection semantics ─────────────────────────────────────────────────────


def test_empty_conditions_match_all():
    rule = _rule(10, duration=3, conditions={"schema_version": 1, "conditions": []})
    result = _eval(_bundle([rule]), "info", None)
    assert result.matched is True
    assert result.duration_days == 3
    assert result.due_at == NOW + timedelta(days=3)


def test_disabled_rules_are_skipped():
    disabled = _rule(10, duration=1, enabled=False, severity="high")
    enabled = _rule(20, duration=9, severity="high")
    result = _eval(_bundle([disabled, enabled]), "high")
    assert result.matched is True
    assert result.rule_id == 20
    assert result.duration_days == 9


def test_priority_order_then_rule_key_tie_break():
    # Input is deliberately out of order.
    low_key = UUID("00000000-0000-0000-0000-000000000001")
    high_key = UUID("ffffffff-ffff-ffff-ffff-ffffffffffff")
    rule_30 = _rule(30, severity="critical")
    rule_10 = _rule(10, severity="critical")
    rule_20 = _rule(20, severity="critical")
    result = _eval(_bundle([rule_30, rule_10, rule_20]), "critical")
    assert result.rule_id == 10

    tie_a = _rule(10, duration=5, severity="high", rule_key=high_key)
    tie_b = _rule(10, duration=7, severity="high", rule_key=low_key)
    tie_result = _eval(_bundle([tie_a, tie_b]), "high")
    assert tie_result.rule_key == low_key
    assert tie_result.duration_days == 7


def test_first_match_wins():
    first = _rule(10, duration=4, severity="high")
    second = _rule(
        20, duration=99, conditions={"schema_version": 1, "conditions": []}
    )
    result = _eval(_bundle([second, first]), "high")
    assert result.rule_id == 10
    assert result.duration_days == 4


def test_no_match_means_no_sla():
    rule = _rule(10, severity="critical")
    result = _eval(_bundle([rule]), "high", None)
    assert result.matched is False
    assert result.due_at is None
    assert result.rule_id is None
    assert result.rule_key is None
    assert result.rule_priority is None
    assert result.duration_days is None


def test_info_has_no_sla_unless_a_rule_defines_it():
    fallback = fallback_bundle()
    no_sla = _eval(fallback, "info", None)
    assert no_sla.matched is False
    assert no_sla.due_at is None

    info_rule = _rule(10, duration=5, severity="info")
    with_sla = _eval(_bundle([info_rule]), "info", None)
    assert with_sla.matched is True
    assert with_sla.duration_days == 5


def test_fallback_constants_match_7_14_30_90():
    bundle = fallback_bundle()
    assert bundle.policy is None
    assert bundle.version is None
    assert bundle.resolution_source == "fallback_constants"
    expected = {"critical": 7, "high": 14, "medium": 30, "low": 90}
    for severity, days in expected.items():
        result = _eval(bundle, severity, None)
        assert result.matched is True
        assert result.duration_days == days
        assert result.due_at == NOW + timedelta(days=days)


# ── dates and breach boundary ───────────────────────────────────────────────


def test_breach_boundary_is_strict():
    due = NOW + timedelta(days=7)
    assert is_breached(due, due) is False
    assert is_breached(due + timedelta(microseconds=1), due) is True
    assert is_breached(due - timedelta(microseconds=1), due) is False
    assert is_breached(NOW, None) is False


def test_utc_arithmetic_is_exactly_n_times_24h_across_dst():
    new_york = ZoneInfo("America/New_York")
    # 2026-03-08 is the US spring-forward date; 2026-03-07 12:00 EST is
    # 17:00 UTC. Seven * 24h later is 2026-03-14 17:00 UTC = 13:00 EDT.
    anchor_local = datetime(2026, 3, 7, 12, 0, tzinfo=new_york)
    anchor_utc = anchor_local.astimezone(UTC)
    rule = _rule(10, duration=7, severity="critical")
    result = evaluate(
        _bundle([rule]),
        {"severity": "critical", "category": None},
        anchor=anchor_utc,
        anchor_source="evaluated_at",
        evaluated_at=anchor_utc,
    )
    assert result.due_at is not None
    assert result.due_at - anchor_utc == timedelta(days=7)
    assert result.due_at.astimezone(new_york).hour == 13
    assert result.due_at.astimezone(new_york).utcoffset() == timedelta(hours=-4)


# ── anchor provenance ───────────────────────────────────────────────────────


def test_anchor_fallback_order_and_source():
    first = datetime(2026, 1, 1, 1, 0, tzinfo=UTC)
    created = datetime(2026, 1, 2, 2, 0, tzinfo=UTC)
    now = datetime(2026, 1, 3, 3, 0, tzinfo=UTC)

    assert resolve_anchor(first, created, now) == (first, "first_seen_at")
    assert resolve_anchor(None, created, now) == (created, "created_at")
    assert resolve_anchor(None, None, now) == (now, "evaluated_at")

    bundle = _bundle([_rule(10, severity="high")])
    result = evaluate_finding(
        bundle,
        {"severity": "high", "category": None},
        first_seen_at=None,
        created_at=created,
        evaluated_at=now,
    )
    assert result.anchor == created
    assert result.anchor_source == "created_at"
    assert result.to_snapshot()["anchor_source"] == "created_at"


# ── snapshot completeness / reproducibility ─────────────────────────────────


def test_snapshot_is_complete_json_and_reproducible():
    rule = _rule(20, duration=14, severity="high")
    result = _eval(_bundle([rule]), "high", None)
    snapshot = result.to_snapshot()

    # JSON-serializable (UUIDs and datetimes are stringified).
    encoded = json.dumps(snapshot)
    assert isinstance(encoded, str)

    required = {
        "schema_version",
        "matched",
        "evaluated",
        "policy_id",
        "policy_version_id",
        "version_number",
        "rule_id",
        "rule_key",
        "rule_priority",
        "duration_days",
        "conditions",
        "anchor",
        "anchor_source",
        "due_at",
        "resolution_source",
        "evaluated_at",
    }
    assert required <= set(snapshot)
    assert snapshot["matched"] is True
    assert snapshot["evaluated"] == {"severity": "high", "category": None}
    assert snapshot["rule_key"] == str(rule.rule_key)
    assert snapshot["conditions"] == rule.conditions
    assert snapshot["resolution_source"] == "org_default"
    assert due_at_from_snapshot(snapshot) == result.due_at


def test_no_match_snapshot_is_still_complete():
    result = _eval(_bundle([_rule(10, severity="critical")]), "low", None)
    snapshot = result.to_snapshot()
    assert snapshot["matched"] is False
    assert snapshot["due_at"] is None
    assert snapshot["duration_days"] is None
    assert snapshot["rule_id"] is None
    assert snapshot["rule_key"] is None
    assert snapshot["conditions"] is None
    assert due_at_from_snapshot(snapshot) is None
    json.dumps(snapshot)


def test_reproduce_due_at_from_snapshot_without_policy_tables():
    rule = _rule(10, duration=30, severity="medium")
    result = _eval(_bundle([rule]), "medium", None)
    snapshot = json.loads(json.dumps(result.to_snapshot()))
    assert due_at_from_snapshot(snapshot) == result.due_at
    assert due_at_from_snapshot(snapshot) == NOW + timedelta(days=30)
