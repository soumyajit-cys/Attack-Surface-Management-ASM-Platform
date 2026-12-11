"""Phase 4b.5 Slice 4: new-organization default seeding.

Every organization creation path must seed the built-in "Default" policy in
the same transaction as the org row. These tests exercise both real endpoints,
the service function directly, the failure-rollback contract, parity with
``FALLBACK_SLA_RULES`` and the Slice 1 migration's ``SEED_SQL``, and a source
guard that fails when a new ``Organization(...)`` construction appears
outside the allowlist.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from models import (
    Organization,
    SlaPolicy,
    SlaPolicyRule,
    SlaPolicyVersion,
    User,
)
from services.findings.sla_config import FALLBACK_SLA_RULES, SCHEMA_VERSION
from services.findings.sla_seed import DEFAULT_POLICY_NAME, seed_default_sla_policy

BACKEND_ROOT = Path(__file__).resolve().parents[2]
MIGRATION_PATH = (
    BACKEND_ROOT
    / "migrations"
    / "versions"
    / "20261206_0001-b7c8d9e0f1a2_phase4b5_sla_policy_schema.py"
)

# Every reviewed ``Organization(...)`` construction in application code. A new
# entry here must also call ``seed_default_sla_policy`` in the same transaction.
ORG_CREATION_ALLOWLIST = {
    "app/api/v1/auth.py",
    "app/api/v1/organizations.py",
}


def _login(client, username: str) -> dict[str, str]:
    response = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": "password123"},
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def _load_seed_sql() -> str:
    spec = importlib.util.spec_from_file_location(
        "phase4b5_sla_migration_for_seed_tests", MIGRATION_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.SEED_SQL


def _load_trigger_sql() -> str:
    spec = importlib.util.spec_from_file_location(
        "phase4b5_sla_migration_triggers_for_seed_tests", MIGRATION_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.TRIGGER_SQL


_DROP_TRIGGER_SQL = """
DROP TRIGGER IF EXISTS trg_sla_rules_immutable ON sla_policy_rules;
DROP TRIGGER IF EXISTS trg_sla_versions_immutable ON sla_policy_versions;
DROP FUNCTION IF EXISTS sla_rules_immutable();
DROP FUNCTION IF EXISTS sla_versions_immutable();
"""


def _assert_seeded_shape(db, org_id: int) -> SlaPolicy:
    org = db.get(Organization, org_id)
    db.refresh(org)
    assert org.default_sla_policy_id is not None

    policy = db.get(SlaPolicy, org.default_sla_policy_id)
    assert policy.name == DEFAULT_POLICY_NAME
    assert policy.created_by is None
    assert policy.archived_at is None
    assert policy.organization_id == org_id
    assert policy.active_version_id is not None

    version = db.get(SlaPolicyVersion, policy.active_version_id)
    assert version.policy_id == policy.id
    assert version.version_number == 1
    assert version.status == "published"
    assert version.published_at is not None
    assert version.created_by is None

    rules = (
        db.query(SlaPolicyRule)
        .filter(SlaPolicyRule.policy_version_id == version.id)
        .order_by(SlaPolicyRule.priority.asc())
        .all()
    )
    expected = {
        priority: (severity, days)
        for severity, priority, days in FALLBACK_SLA_RULES
    }
    assert [rule.priority for rule in rules] == sorted(expected)
    for rule in rules:
        severity, days = expected[rule.priority]
        assert rule.duration_days == days
        assert rule.is_enabled is True
        assert rule.conditions == {
            "schema_version": SCHEMA_VERSION,
            "conditions": [
                {"field": "severity", "op": "eq", "value": severity}
            ],
        }
    return policy


# ── creation paths ──────────────────────────────────────────────────────────


def test_registration_seeds_default_policy(client, db):
    response = client.post(
        "/api/v1/auth/register",
        json={
            "username": "seedreg",
            "email": "seedreg@example.com",
            "password": "password123",
            "organization": "Seed Register Org",
        },
    )
    assert response.status_code == 201, response.text
    db.expire_all()
    org = (
        db.query(Organization)
        .filter(Organization.name == "Seed Register Org")
        .one()
    )
    _assert_seeded_shape(db, org.id)


def test_create_organization_seeds_default_policy(client, db, org_factory):
    org_factory("Seed Caller Org", "seedcaller", "seedcaller@example.com")
    headers = _login(client, "seedcaller")
    db.commit()
    response = client.post(
        "/api/v1/organizations",
        json={"name": "Seed Second Org"},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    db.expire_all()
    org = (
        db.query(Organization)
        .filter(Organization.name == "Seed Second Org")
        .one()
    )
    _assert_seeded_shape(db, org.id)


def test_seed_service_is_idempotent(db, org_factory):
    org, _ = org_factory("Seed Idempotent", "seedidem", "seedidem@example.com")
    first = seed_default_sla_policy(db, org.id)
    db.commit()
    second = seed_default_sla_policy(db, org.id)
    db.commit()

    assert first.id == second.id
    assert (
        db.query(SlaPolicy)
        .filter(SlaPolicy.organization_id == org.id)
        .count()
        == 1
    )
    assert (
        db.query(SlaPolicyVersion)
        .filter(SlaPolicyVersion.policy_id == first.id)
        .count()
        == 1
    )


def test_org_factory_is_not_seeded(db, org_factory):
    """The test factory stays unseeded; constants remain the safety net."""
    org, _ = org_factory("Seed Factory Org", "seedfactory", "sf@example.com")
    db.refresh(org)
    assert org.default_sla_policy_id is None


def test_seed_works_with_slice1_immutability_triggers(db, org_factory):
    """Seeding order is safe when the real Slice 1 triggers are installed."""
    from sqlalchemy.exc import DBAPIError

    db.connection().exec_driver_sql(
        _load_trigger_sql(), execution_options={"no_parameters": True}
    )
    db.commit()
    try:
        org, _ = org_factory(
            "Seed Trigger Org", "seedtrig", "seedtrig@example.com"
        )
        db.flush()
        policy = seed_default_sla_policy(db, org.id)
        db.commit()

        _assert_seeded_shape(db, org.id)

        # The published version is frozen: the trigger rejects late writes.
        version = db.get(SlaPolicyVersion, policy.active_version_id)
        version.notes = "late mutation"
        with pytest.raises(DBAPIError):
            db.flush()
        db.rollback()
    finally:
        db.connection().exec_driver_sql(
            _DROP_TRIGGER_SQL, execution_options={"no_parameters": True}
        )
        db.commit()


# ── failure rolls back the org insert ───────────────────────────────────────

def test_registration_rolls_back_when_seeding_fails(
    client, db, monkeypatch
):
    import app.api.v1.auth as auth_module

    def boom(*_args, **_kwargs):
        raise RuntimeError("seed failed")

    monkeypatch.setattr(auth_module, "seed_default_sla_policy", boom)

    with pytest.raises(RuntimeError):
        client.post(
            "/api/v1/auth/register",
            json={
                "username": "seedfail",
                "email": "seedfail@example.com",
                "password": "password123",
                "organization": "Seed Failure Org",
            },
        )

    db.rollback()
    assert (
        db.query(Organization)
        .filter(Organization.name == "Seed Failure Org")
        .count()
        == 0
    )
    assert (
        db.query(User).filter(User.username == "seedfail").count() == 0
    )


def test_create_organization_rolls_back_when_seeding_fails(
    client, db, org_factory, monkeypatch
):
    import app.api.v1.organizations as organizations_module

    org_factory("Seed Rollback Caller", "seedrb", "seedrb@example.com")
    headers = _login(client, "seedrb")
    db.commit()

    def boom(*_args, **_kwargs):
        raise RuntimeError("seed failed")

    monkeypatch.setattr(
        organizations_module, "seed_default_sla_policy", boom
    )

    with pytest.raises(RuntimeError):
        client.post(
            "/api/v1/organizations",
            json={"name": "Seed Rollback Org"},
            headers=headers,
        )

    db.rollback()
    assert (
        db.query(Organization)
        .filter(Organization.name == "Seed Rollback Org")
        .count()
        == 0
    )


# ── parity: service seed == fallback constants == migration SEED_SQL ────────


def test_seeded_policy_matches_fallback_and_migration_seed(db, org_factory):
    service_org, _ = org_factory(
        "Seed Service Org", "seedsvc", "seedsvc@example.com"
    )
    seed_default_sla_policy(db, service_org.id)
    db.commit()

    migration_org, _ = org_factory(
        "Seed Migration Org", "seedmig", "seedmig@example.com"
    )
    db.flush()
    db.connection().exec_driver_sql(
        _load_seed_sql(), execution_options={"no_parameters": True}
    )
    db.commit()
    db.expire_all()

    service_policy = _assert_seeded_shape(db, service_org.id)
    migration_policy = _assert_seeded_shape(db, migration_org.id)

    def shape(policy: SlaPolicy):
        version = db.get(SlaPolicyVersion, policy.active_version_id)
        rules = (
            db.query(SlaPolicyRule)
            .filter(SlaPolicyRule.policy_version_id == version.id)
            .order_by(SlaPolicyRule.priority.asc())
            .all()
        )
        return [
            (
                rule.priority,
                rule.duration_days,
                rule.is_enabled,
                rule.conditions,
            )
            for rule in rules
        ]

    assert shape(service_policy) == shape(migration_policy)


# ── source guard ────────────────────────────────────────────────────────────


def test_org_creation_sites_are_wired_for_seeding():
    roots = [
        BACKEND_ROOT / "app",
        BACKEND_ROOT / "services",
        BACKEND_ROOT / "tasks",
        BACKEND_ROOT / "scripts",
    ]
    files: list[Path] = []
    for root in roots:
        if root.exists():
            files.extend(sorted(root.rglob("*.py")))
    main_py = BACKEND_ROOT / "main.py"
    if main_py.exists():
        files.append(main_py)

    offenders: list[str] = []
    for path in files:
        rel = path.relative_to(BACKEND_ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("class Organization("):
                continue
            if "Organization(" in line and rel not in ORG_CREATION_ALLOWLIST:
                offenders.append(f"{rel}:{lineno}: {stripped}")

    assert not offenders, (
        "New Organization(...) construction sites must call "
        "services.findings.sla_seed.seed_default_sla_policy in the same "
        "transaction and be added to ORG_CREATION_ALLOWLIST:\n"
        + "\n".join(f"  - {entry}" for entry in offenders)
    )

    # The reviewed sites must actually invoke the seeder.
    for rel in ORG_CREATION_ALLOWLIST:
        text = (BACKEND_ROOT / rel).read_text(encoding="utf-8")
        assert "seed_default_sla_policy" in text, (
            f"{rel} constructs an Organization but does not seed its default"
        )
