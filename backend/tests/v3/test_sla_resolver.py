"""Phase 4b.5 Slice 3: database-backed SLA resolver and precedence."""

from __future__ import annotations

import importlib.util
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import event
from sqlalchemy.orm import sessionmaker

from models import (
    Asset,
    SlaPolicy,
    SlaPolicyAssignment,
    SlaPolicyRule,
    SlaPolicyVersion,
)
from services.findings.sla import (
    RESOLUTION_ASSET_ASSIGNMENT,
    RESOLUTION_FALLBACK_CONSTANTS,
    RESOLUTION_ORG_DEFAULT,
    evaluate,
    fallback_bundle,
    resolve_for_asset,
    resolve_for_assets,
    resolve_for_org,
)

UTC = timezone.utc
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
MIGRATION_PATH = (
    Path(__file__).resolve().parents[2]
    / "migrations"
    / "versions"
    / "20261206_0001-b7c8d9e0f1a2_phase4b5_sla_policy_schema.py"
)


def _conditions(field: str, op: str, value) -> dict:
    return {
        "schema_version": 1,
        "conditions": [{"field": field, "op": op, "value": value}],
    }


def _add_rule(
    db,
    version: SlaPolicyVersion,
    *,
    priority: int,
    duration: int,
    severity: str = "critical",
    enabled: bool = True,
    conditions: dict | None = None,
) -> SlaPolicyRule:
    rule = SlaPolicyRule(
        policy_version_id=version.id,
        rule_key=uuid4(),
        priority=priority,
        is_enabled=enabled,
        duration_days=duration,
        conditions=(
            conditions
            if conditions is not None
            else _conditions("severity", "eq", severity)
        ),
    )
    db.add(rule)
    db.flush()
    return rule


def _add_version(
    db,
    policy: SlaPolicy,
    *,
    version_number: int = 1,
    publish: bool = True,
    rules: tuple[dict, ...] = (),
) -> SlaPolicyVersion:
    version = SlaPolicyVersion(
        policy_id=policy.id,
        version_number=version_number,
        status="published" if publish else "draft",
        edit_version=1,
        published_at=NOW if publish else None,
    )
    db.add(version)
    db.flush()
    for spec in rules:
        _add_rule(db, version, **spec)
    return version


def _make_policy(
    db,
    organization_id: int,
    name: str,
    *,
    rules: tuple[dict, ...] = (),
    publish: bool = True,
    archived: bool = False,
    active: bool = True,
) -> tuple[SlaPolicy, SlaPolicyVersion]:
    policy = SlaPolicy(
        organization_id=organization_id,
        name=name,
        archived_at=NOW if archived else None,
    )
    db.add(policy)
    db.flush()
    version = _add_version(db, policy, publish=publish, rules=rules)
    if active:
        policy.active_version_id = version.id
    db.commit()
    return policy, version


def _make_asset(db, organization_id: int, name: str) -> Asset:
    asset = Asset(organization_id=organization_id, name=name)
    db.add(asset)
    db.commit()
    return asset


def _assign(db, organization_id: int, asset_id: int, policy_id: int) -> None:
    db.add(
        SlaPolicyAssignment(
            organization_id=organization_id,
            asset_id=asset_id,
            policy_id=policy_id,
        )
    )
    db.commit()


def _evaluate(bundle, severity: str):
    return evaluate(
        bundle,
        {"severity": severity, "category": None},
        anchor=NOW,
        anchor_source="evaluated_at",
        evaluated_at=NOW,
    )


def _load_seed_sql() -> str:
    spec = importlib.util.spec_from_file_location(
        "phase4b5_sla_migration_for_slice3_tests", MIGRATION_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.SEED_SQL


# ── resolution precedence ───────────────────────────────────────────────────


def test_default_policy_is_used_and_evaluated(db, org_factory):
    org, _ = org_factory("SLA Resolve Org", "slaresolve", "slaresolve@example.com")
    policy, version = _make_policy(
        db,
        org.id,
        "Default SLA",
        rules=(
            {"priority": 10, "duration": 7, "severity": "critical"},
            {"priority": 20, "duration": 14, "severity": "high"},
        ),
    )
    org.default_sla_policy_id = policy.id
    db.commit()

    bundle = resolve_for_org(db, org.id)
    assert bundle.resolution_source == RESOLUTION_ORG_DEFAULT
    assert bundle.policy is not None and bundle.policy.id == policy.id
    assert bundle.version is not None and bundle.version.id == version.id
    assert len(bundle.rules) == 2

    result = _evaluate(bundle, "high")
    assert result.matched is True
    assert result.due_at == NOW + timedelta(days=14)
    assert result.policy_id == policy.id
    assert result.policy_version_id == version.id
    assert result.version_number == 1


def test_asset_assignment_beats_default_then_constants(db, org_factory):
    org, _ = org_factory("SLA Precedence", "slaprec", "slaprec@example.com")
    default_policy, _ = _make_policy(
        db,
        org.id,
        "Default",
        rules=({"priority": 10, "duration": 14, "severity": "high"},),
    )
    org.default_sla_policy_id = default_policy.id
    db.commit()
    assigned_policy, _ = _make_policy(
        db,
        org.id,
        "Assigned",
        rules=({"priority": 10, "duration": 2, "severity": "high"},),
    )

    assigned_asset = _make_asset(db, org.id, "assigned.example.com")
    default_asset = _make_asset(db, org.id, "default.example.com")
    _assign(db, org.id, assigned_asset.id, assigned_policy.id)

    bundle = resolve_for_asset(db, org.id, assigned_asset.id)
    assert bundle.resolution_source == RESOLUTION_ASSET_ASSIGNMENT
    assert _evaluate(bundle, "high").duration_days == 2

    bundle = resolve_for_asset(db, org.id, default_asset.id)
    assert bundle.resolution_source == RESOLUTION_ORG_DEFAULT
    assert _evaluate(bundle, "high").duration_days == 14

    # A third organization with no policy at all uses the constants.
    other, _ = org_factory("SLA Constants", "slaconst", "slaconst@example.com")
    other_asset = _make_asset(db, other.id, "constants.example.com")
    bundle = resolve_for_asset(db, other.id, other_asset.id)
    assert bundle.resolution_source == RESOLUTION_FALLBACK_CONSTANTS
    assert _evaluate(bundle, "high").duration_days == 14


def test_bulk_resolution_mixes_assignment_and_default(db, org_factory):
    org, _ = org_factory("SLA Bulk", "slabulk", "slabulk@example.com")
    default_policy, _ = _make_policy(
        db,
        org.id,
        "Default",
        rules=({"priority": 10, "duration": 30, "severity": "medium"},),
    )
    org.default_sla_policy_id = default_policy.id
    db.commit()
    assigned_policy, _ = _make_policy(
        db,
        org.id,
        "Assigned",
        rules=({"priority": 10, "duration": 5, "severity": "medium"},),
    )

    assigned_asset = _make_asset(db, org.id, "bulk-assigned.example.com")
    default_asset = _make_asset(db, org.id, "bulk-default.example.com")
    _assign(db, org.id, assigned_asset.id, assigned_policy.id)

    resolved = resolve_for_assets(
        db, org.id, [assigned_asset.id, default_asset.id]
    )
    assert set(resolved) == {assigned_asset.id, default_asset.id}
    assert resolved[assigned_asset.id].resolution_source == (
        RESOLUTION_ASSET_ASSIGNMENT
    )
    assert resolved[default_asset.id].resolution_source == (
        RESOLUTION_ORG_DEFAULT
    )
    assert _evaluate(resolved[assigned_asset.id], "medium").duration_days == 5
    assert _evaluate(resolved[default_asset.id], "medium").duration_days == 30


# ── skipping invalid policies ───────────────────────────────────────────────


def test_archived_default_falls_through_and_logs(db, org_factory, caplog):
    org, _ = org_factory("SLA Archived", "slaarch", "slaarch@example.com")
    policy, _ = _make_policy(
        db,
        org.id,
        "Archived Default",
        rules=({"priority": 10, "duration": 1, "severity": "high"},),
        archived=True,
    )
    org.default_sla_policy_id = policy.id
    db.commit()

    with caplog.at_level(logging.WARNING, logger="services.findings.sla"):
        bundle = resolve_for_org(db, org.id)

    assert bundle.resolution_source == RESOLUTION_FALLBACK_CONSTANTS
    assert _evaluate(bundle, "high").duration_days == 14
    assert "sla_policy_skipped" in caplog.text
    assert "archived" in caplog.text
    assert "sla_policy_missing_default" in caplog.text


def test_no_active_version_falls_through_and_logs(db, org_factory, caplog):
    org, _ = org_factory("SLA No Active", "slanoactive", "slanoactive@example.com")
    policy, _ = _make_policy(
        db,
        org.id,
        "No Active",
        rules=({"priority": 10, "duration": 1, "severity": "high"},),
        active=False,
    )
    org.default_sla_policy_id = policy.id
    db.commit()

    with caplog.at_level(logging.WARNING, logger="services.findings.sla"):
        bundle = resolve_for_org(db, org.id)

    assert bundle.resolution_source == RESOLUTION_FALLBACK_CONSTANTS
    assert "no_active_version" in caplog.text


def test_draft_active_version_falls_through_and_logs(db, org_factory, caplog):
    org, _ = org_factory("SLA Draft", "sladraft", "sladraft@example.com")
    policy, _ = _make_policy(
        db,
        org.id,
        "Draft Active",
        rules=({"priority": 10, "duration": 1, "severity": "high"},),
        publish=False,
    )
    org.default_sla_policy_id = policy.id
    db.commit()

    with caplog.at_level(logging.WARNING, logger="services.findings.sla"):
        bundle = resolve_for_org(db, org.id)

    assert bundle.resolution_source == RESOLUTION_FALLBACK_CONSTANTS
    assert "active_version_not_published" in caplog.text


def test_invalid_assignment_falls_back_to_default(db, org_factory, caplog):
    org, _ = org_factory("SLA Bad Assignment", "slabadassign", "slabadassign@example.com")
    default_policy, _ = _make_policy(
        db,
        org.id,
        "Default",
        rules=({"priority": 10, "duration": 14, "severity": "high"},),
    )
    org.default_sla_policy_id = default_policy.id
    db.commit()
    archived_policy, _ = _make_policy(
        db,
        org.id,
        "Archived Assignment",
        rules=({"priority": 10, "duration": 1, "severity": "high"},),
        archived=True,
    )
    asset = _make_asset(db, org.id, "bad-assignment.example.com")
    _assign(db, org.id, asset.id, archived_policy.id)

    with caplog.at_level(logging.WARNING, logger="services.findings.sla"):
        bundle = resolve_for_asset(db, org.id, asset.id)

    assert bundle.resolution_source == RESOLUTION_ORG_DEFAULT
    assert _evaluate(bundle, "high").duration_days == 14
    assert "sla_policy_skipped" in caplog.text


# ── cross-org isolation ─────────────────────────────────────────────────────


def test_cross_org_policies_and_assignments_are_never_used(db, org_factory):
    org_a, _ = org_factory("SLA Tenant A", "slatena", "slatena@example.com")
    org_b, _ = org_factory("SLA Tenant B", "slatenb", "slatenb@example.com")

    b_default, _ = _make_policy(
        db,
        org_b.id,
        "B Default",
        rules=({"priority": 10, "duration": 1, "severity": "high"},),
    )
    org_b.default_sla_policy_id = b_default.id
    db.commit()
    b_assigned, _ = _make_policy(
        db,
        org_b.id,
        "B Assigned",
        rules=({"priority": 10, "duration": 2, "severity": "high"},),
    )
    b_asset = _make_asset(db, org_b.id, "tenant-b.example.com")
    _assign(db, org_b.id, b_asset.id, b_assigned.id)

    # Tenant A has no rows at all; every lookup must fall back to constants.
    bundle = resolve_for_org(db, org_a.id)
    assert bundle.resolution_source == RESOLUTION_FALLBACK_CONSTANTS
    assert _evaluate(bundle, "high").duration_days == 14

    # Even if Tenant A somehow asks for Tenant B's asset id, Tenant B's
    # assignment and policy must not be used.
    bundle = resolve_for_asset(db, org_a.id, b_asset.id)
    assert bundle.resolution_source == RESOLUTION_FALLBACK_CONSTANTS
    assert _evaluate(bundle, "high").duration_days == 14

    resolved = resolve_for_assets(db, org_a.id, [b_asset.id])
    assert resolved[b_asset.id].resolution_source == RESOLUTION_FALLBACK_CONSTANTS


def test_null_default_pointer_falls_back_to_constants(db, org_factory, caplog):
    org, _ = org_factory("SLA Null Default", "slanulldef", "slanulldef@example.com")
    assert org.default_sla_policy_id is None

    with caplog.at_level(logging.WARNING, logger="services.findings.sla"):
        bundle = resolve_for_org(db, org.id)

    assert bundle.resolution_source == RESOLUTION_FALLBACK_CONSTANTS
    assert "sla_policy_missing_default" in caplog.text


# ── seeded default parity ───────────────────────────────────────────────────


def test_seeded_default_matches_constant_fallback(db, org_factory):
    org, _ = org_factory("SLA Seed Org", "slaseed", "slaseed@example.com")
    db.connection().exec_driver_sql(
        _load_seed_sql(), execution_options={"no_parameters": True}
    )
    db.commit()
    db.expire_all()

    seeded = resolve_for_org(db, org.id)
    assert seeded.resolution_source == RESOLUTION_ORG_DEFAULT
    assert seeded.policy is not None
    assert seeded.policy.name == "Default"
    assert seeded.rules

    fallback = fallback_bundle()
    for severity in ("critical", "high", "medium", "low"):
        seeded_result = _evaluate(seeded, severity)
        fallback_result = _evaluate(fallback, severity)
        assert seeded_result.matched is fallback_result.matched is True
        assert seeded_result.duration_days == fallback_result.duration_days
        assert seeded_result.due_at == fallback_result.due_at

    for severity in ("info", "unknown"):
        assert _evaluate(seeded, severity).matched is False
        assert _evaluate(fallback, severity).matched is False


# ── pinning and snapshots ───────────────────────────────────────────────────


def test_bundle_is_pinned_against_active_version_changes(db, org_factory):
    org, _ = org_factory("SLA Pinning", "slapin", "slapin@example.com")
    policy, v1 = _make_policy(
        db,
        org.id,
        "Pinned",
        rules=({"priority": 10, "duration": 14, "severity": "high"},),
    )
    org.default_sla_policy_id = policy.id
    db.commit()

    old_bundle = resolve_for_org(db, org.id)
    assert old_bundle.version is not None and old_bundle.version.id == v1.id
    assert _evaluate(old_bundle, "high").duration_days == 14

    v2 = _add_version(
        db,
        policy,
        version_number=2,
        rules=({"priority": 10, "duration": 1, "severity": "high"},),
    )
    policy.active_version_id = v2.id
    db.commit()
    db.expire_all()

    # The already-resolved bundle is an immutable snapshot.
    assert _evaluate(old_bundle, "high").duration_days == 14

    new_bundle = resolve_for_org(db, org.id)
    assert new_bundle.version is not None and new_bundle.version.id == v2.id
    assert _evaluate(new_bundle, "high").duration_days == 1


# ── malformed data and gaps ─────────────────────────────────────────────────


def test_malformed_stored_rule_is_skipped_and_logged(db, org_factory, caplog):
    org, _ = org_factory("SLA Malformed", "slamalformed", "slamalformed@example.com")
    policy, _ = _make_policy(
        db,
        org.id,
        "Malformed Rule",
        rules=(
            {"priority": 20, "duration": 14, "severity": "high"},
            {
                "priority": 10,
                "duration": 1,
                "conditions": {"schema_version": 99, "conditions": []},
            },
        ),
    )
    org.default_sla_policy_id = policy.id
    db.commit()

    with caplog.at_level(logging.WARNING, logger="services.findings.sla"):
        bundle = resolve_for_org(db, org.id)

    assert [rule.priority for rule in bundle.rules] == [20]
    assert _evaluate(bundle, "high").duration_days == 14
    assert "sla_rule_invalid" in caplog.text


def test_published_version_without_rules_yields_no_sla(db, org_factory):
    org, _ = org_factory("SLA Empty", "slaempty", "slaempty@example.com")
    policy, _ = _make_policy(db, org.id, "Empty", rules=())
    org.default_sla_policy_id = policy.id
    db.commit()

    bundle = resolve_for_org(db, org.id)
    assert bundle.resolution_source == RESOLUTION_ORG_DEFAULT
    assert bundle.rules == ()
    result = _evaluate(bundle, "critical")
    assert result.matched is False
    assert result.due_at is None


# ── query budget ────────────────────────────────────────────────────────────


def test_bulk_resolution_query_count_is_independent_of_asset_count(
    db, org_factory
):
    org, _ = org_factory("SLA Query Count", "slaqcount", "slaqcount@example.com")
    policy, _ = _make_policy(
        db,
        org.id,
        "Default",
        rules=({"priority": 10, "duration": 14, "severity": "high"},),
    )
    org.default_sla_policy_id = policy.id
    db.commit()

    assets = [
        _make_asset(db, org.id, f"qcount-{index}.example.com")
        for index in range(20)
    ]
    for asset in assets:
        _assign(db, org.id, asset.id, policy.id)

    org_id = org.id
    asset_ids = [asset.id for asset in assets]
    engine = db.get_bind()
    sessions = sessionmaker(bind=engine, expire_on_commit=False)

    def count_queries(asset_count: int) -> int:
        session = sessions()
        statements: list[str] = []

        def record(conn, cursor, statement, parameters, context, many):
            statements.append(statement)

        event.listen(engine, "before_cursor_execute", record)
        try:
            resolve_for_assets(
                session,
                org_id,
                asset_ids[:asset_count],
            )
        finally:
            event.remove(engine, "before_cursor_execute", record)
            session.close()
        return len(statements)

    one = count_queries(1)
    twenty = count_queries(20)
    assert one == twenty
    assert one <= 12
