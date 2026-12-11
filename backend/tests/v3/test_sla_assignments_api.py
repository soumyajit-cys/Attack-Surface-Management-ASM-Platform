"""Phase 4b.5 Slice 4: organization default + asset SLA assignment API.

Covers the two step-up-protected write surfaces added by Slice 4:

* ``PUT /api/v1/organizations/sla-default-policy``
* ``PUT | DELETE /api/v1/assets/{asset_id}/sla-policy``

Plus precedence visibility through the resolver, future-only semantics,
Slice 2 archive/deactivate interplay, tenant isolation, RBAC and the
assignment-vs-archive/deactivate races.
"""

from __future__ import annotations

import asyncio
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from config import settings
from models import (
    Asset,
    AuditLog,
    Finding,
    Organization,
    SlaPolicy,
    SlaPolicyAssignment,
    SlaPolicyRule,
    SlaPolicyVersion,
    User,
)
from auth.security import hash_password
from services.findings.sla import (
    RESOLUTION_ASSET_ASSIGNMENT,
    RESOLUTION_FALLBACK_CONSTANTS,
    RESOLUTION_ORG_DEFAULT,
    resolve_for_asset,
)

BASE = "/api/v1"
DEFAULT_URL = f"{BASE}/organizations/sla-default-policy"
NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)


# ── fixtures / helpers ──────────────────────────────────────────────────────


def _login(client, username: str) -> dict[str, str]:
    response = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": "password123"},
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def _stepup(client, headers: dict[str, str]) -> None:
    response = client.post(
        "/api/v1/auth/step-up",
        json={"password": "password123"},
        headers=headers,
    )
    assert response.status_code == 200, response.text


def _make_user(db, org_id: int, username: str, role: str) -> User:
    user = User(
        organization_id=org_id,
        username=username,
        email=f"{username}@example.com",
        password_hash=hash_password("password123"),
        role=role,
    )
    db.add(user)
    db.commit()
    return user


@pytest.fixture()
def admin(client, db, org_factory):
    org, user = org_factory(
        "SLA Slice4 Org", "sla4admin", "sla4admin@example.com"
    )
    headers = _login(client, "sla4admin")
    _stepup(client, headers)
    return {
        "org": org,
        "user": user,
        "headers": headers,
        "db": db,
    }


def _published_policy(
    db,
    org_id: int,
    name: str,
    *,
    severity: str = "high",
    duration: int = 14,
    archived: bool = False,
    active: bool = True,
    publish: bool = True,
) -> tuple[SlaPolicy, SlaPolicyVersion, SlaPolicyRule]:
    policy = SlaPolicy(
        organization_id=org_id,
        name=name,
        archived_at=NOW if archived else None,
    )
    db.add(policy)
    db.flush()
    version = SlaPolicyVersion(
        policy_id=policy.id,
        version_number=1,
        status="published" if publish else "draft",
        edit_version=1,
        published_at=NOW if publish else None,
    )
    db.add(version)
    db.flush()
    rule = SlaPolicyRule(
        policy_version_id=version.id,
        priority=10,
        is_enabled=True,
        duration_days=duration,
        conditions={
            "schema_version": 1,
            "conditions": [
                {"field": "severity", "op": "eq", "value": severity}
            ],
        },
    )
    db.add(rule)
    db.flush()
    if active:
        policy.active_version_id = version.id
    db.commit()
    return policy, version, rule


def _asset(db, org_id: int, name: str) -> Asset:
    asset = Asset(organization_id=org_id, name=name)
    db.add(asset)
    db.commit()
    return asset


def _put_default(client, headers, policy_id: int):
    return client.put(DEFAULT_URL, json={"policy_id": policy_id}, headers=headers)


def _put_assign(client, headers, asset_id: int, policy_id: int):
    return client.put(
        f"{BASE}/assets/{asset_id}/sla-policy",
        json={"policy_id": policy_id},
        headers=headers,
    )


def _delete_assign(client, headers, asset_id: int):
    return client.delete(
        f"{BASE}/assets/{asset_id}/sla-policy", headers=headers
    )


def _error_code(response) -> str:
    return response.json()["error"]["code"]


# ── default pointer ─────────────────────────────────────────────────────────


def test_set_default_policy_success_and_noop(client, admin, db):
    org = admin["org"]
    headers = admin["headers"]
    first, _, _ = _published_policy(db, org.id, "First default")
    second, _, _ = _published_policy(db, org.id, "Second default")

    response = _put_default(client, headers, first.id)
    assert response.status_code == 200, response.text
    assert response.json() == {
        "organization_id": org.id,
        "default_sla_policy_id": first.id,
    }
    db.expire_all()
    assert db.get(Organization, org.id).default_sla_policy_id == first.id

    # Re-setting the current default is a 200 no-op: no second audit row.
    noop = _put_default(client, headers, first.id)
    assert noop.status_code == 200, noop.text
    assert noop.json()["default_sla_policy_id"] == first.id

    changed = _put_default(client, headers, second.id)
    assert changed.status_code == 200, changed.text
    db.expire_all()
    assert db.get(Organization, org.id).default_sla_policy_id == second.id

    audits = (
        db.query(AuditLog)
        .filter(
            AuditLog.organization_id == org.id,
            AuditLog.action == "sla_policy.default_changed",
        )
        .all()
    )
    assert len(audits) == 2


def test_set_default_refuses_archived_policy(client, admin, db):
    org = admin["org"]
    headers = admin["headers"]
    archived, _, _ = _published_policy(
        db, org.id, "Archived default", archived=True
    )
    response = _put_default(client, headers, archived.id)
    assert response.status_code == 409, response.text
    assert _error_code(response) == "sla_not_active"
    db.expire_all()
    assert db.get(Organization, org.id).default_sla_policy_id is None


def test_set_default_refuses_no_active_version(client, admin, db):
    org = admin["org"]
    headers = admin["headers"]
    policy, _, _ = _published_policy(
        db, org.id, "No active default", active=False
    )
    response = _put_default(client, headers, policy.id)
    assert response.status_code == 409, response.text
    assert _error_code(response) == "sla_not_active"


def test_set_default_refuses_unpublished_active_version(client, admin, db):
    org = admin["org"]
    headers = admin["headers"]
    policy, version, _ = _published_policy(
        db, org.id, "Draft active default", publish=False
    )
    # Point active_version_id at the draft deliberately (DB allows it; the
    # API is responsible for refusing it).
    policy.active_version_id = version.id
    db.commit()

    response = _put_default(client, headers, policy.id)
    assert response.status_code == 409, response.text
    assert _error_code(response) == "sla_not_active"


def test_set_default_refuses_foreign_and_missing_policy(
    client, admin, db, org_factory
):
    org = admin["org"]
    headers = admin["headers"]
    other, _ = org_factory("SLA Slice4 Other", "sla4other", "sla4other@x.com")
    foreign, _, _ = _published_policy(db, other.id, "Foreign default")

    foreign_response = _put_default(client, headers, foreign.id)
    assert foreign_response.status_code == 404, foreign_response.text
    assert _error_code(foreign_response) == "sla_policy_not_found"

    missing = _put_default(client, headers, 999_999)
    assert missing.status_code == 404, missing.text
    assert _error_code(missing) == "sla_policy_not_found"

    db.expire_all()
    assert db.get(Organization, org.id).default_sla_policy_id is None


# ── asset assignment ────────────────────────────────────────────────────────


def test_assign_replace_noop_unassign(client, admin, db):
    org = admin["org"]
    headers = admin["headers"]
    first, _, _ = _published_policy(db, org.id, "Assigned first", duration=2)
    second, _, _ = _published_policy(db, org.id, "Assigned second", duration=5)
    asset = _asset(db, org.id, "assign.example.com")

    assigned = _put_assign(client, headers, asset.id, first.id)
    assert assigned.status_code == 200, assigned.text
    assert assigned.json() == {"asset_id": asset.id, "policy_id": first.id}
    bundle = resolve_for_asset(db, org.id, asset.id)
    assert bundle.resolution_source == RESOLUTION_ASSET_ASSIGNMENT
    assert bundle.policy.id == first.id

    replaced = _put_assign(client, headers, asset.id, second.id)
    assert replaced.status_code == 200, replaced.text
    assert replaced.json()["policy_id"] == second.id

    noop = _put_assign(client, headers, asset.id, second.id)
    assert noop.status_code == 200, noop.text
    db.expire_all()
    assignment = (
        db.query(SlaPolicyAssignment)
        .filter(
            SlaPolicyAssignment.organization_id == org.id,
            SlaPolicyAssignment.asset_id == asset.id,
        )
        .one()
    )
    assert assignment.policy_id == second.id

    removed = _delete_assign(client, headers, asset.id)
    assert removed.status_code == 204, removed.text
    again = _delete_assign(client, headers, asset.id)
    assert again.status_code == 204, again.text
    db.expire_all()
    assert (
        db.query(SlaPolicyAssignment)
        .filter(SlaPolicyAssignment.asset_id == asset.id)
        .count()
        == 0
    )

    audits = (
        db.query(AuditLog)
        .filter(
            AuditLog.organization_id == org.id,
            AuditLog.action.in_(
                ["sla_policy.assigned", "sla_policy.unassigned"]
            ),
        )
        .order_by(AuditLog.id.asc())
        .all()
    )
    # first assign, replace, unassign; no-op and repeat delete write nothing.
    assert [a.action for a in audits] == [
        "sla_policy.assigned",
        "sla_policy.assigned",
        "sla_policy.unassigned",
    ]


def test_assign_foreign_asset_is_404(client, admin, db, org_factory):
    org = admin["org"]
    headers = admin["headers"]
    policy, _, _ = _published_policy(db, org.id, "Own policy")
    other, _ = org_factory("SLA Foreign Asset", "sla4fa", "sla4fa@x.com")
    foreign_asset = _asset(db, other.id, "foreign.example.com")

    response = _put_assign(client, headers, foreign_asset.id, policy.id)
    assert response.status_code == 404, response.text
    assert _error_code(response) == "asset_not_found"

    delete_response = _delete_assign(client, headers, foreign_asset.id)
    assert delete_response.status_code == 404, delete_response.text


def test_assign_foreign_policy_is_409(client, admin, db, org_factory):
    org = admin["org"]
    headers = admin["headers"]
    other, _ = org_factory("SLA Foreign Policy", "sla4fp", "sla4fp@x.com")
    foreign, _, _ = _published_policy(db, other.id, "Foreign policy")
    asset = _asset(db, org.id, "own-asset.example.com")

    response = _put_assign(client, headers, asset.id, foreign.id)
    assert response.status_code == 409, response.text
    assert _error_code(response) == "sla_cross_tenant_assignment"


def test_assign_archived_or_inactive_policy_is_409(client, admin, db):
    org = admin["org"]
    headers = admin["headers"]
    archived, _, _ = _published_policy(
        db, org.id, "Archived assignment", archived=True
    )
    inactive, _, _ = _published_policy(
        db, org.id, "Inactive assignment", active=False
    )
    asset = _asset(db, org.id, "ineligible.example.com")

    archived_response = _put_assign(client, headers, asset.id, archived.id)
    assert archived_response.status_code == 409, archived_response.text
    assert _error_code(archived_response) == "sla_not_active"

    inactive_response = _put_assign(client, headers, asset.id, inactive.id)
    assert inactive_response.status_code == 409, inactive_response.text
    assert _error_code(inactive_response) == "sla_not_active"


# ── precedence / resolver visibility ────────────────────────────────────────


def test_assignment_overrides_default_and_unassign_restores_default(
    client, admin, db
):
    org = admin["org"]
    headers = admin["headers"]
    default_policy, _, _ = _published_policy(
        db, org.id, "Org default", duration=30
    )
    override, _, _ = _published_policy(db, org.id, "Asset override", duration=1)
    assert _put_default(client, headers, default_policy.id).status_code == 200
    asset = _asset(db, org.id, "precedence.example.com")

    assert _put_assign(client, headers, asset.id, override.id).status_code == 200
    bundle = resolve_for_asset(db, org.id, asset.id)
    assert bundle.resolution_source == RESOLUTION_ASSET_ASSIGNMENT
    assert bundle.policy.id == override.id

    assert _delete_assign(client, headers, asset.id).status_code == 204
    db.expire_all()
    bundle = resolve_for_asset(db, org.id, asset.id)
    assert bundle.resolution_source == RESOLUTION_ORG_DEFAULT
    assert bundle.policy.id == default_policy.id


def test_unassigned_org_without_default_falls_back_to_constants(
    client, admin, db
):
    org = admin["org"]
    headers = admin["headers"]
    asset = _asset(db, org.id, "constants.example.com")
    bundle = resolve_for_asset(db, org.id, asset.id)
    assert bundle.resolution_source == RESOLUTION_FALLBACK_CONSTANTS


# ── future-only ─────────────────────────────────────────────────────────────


def test_default_and_assignment_changes_do_not_touch_findings(
    client, admin, db
):
    org = admin["org"]
    headers = admin["headers"]
    first, first_version, first_rule = _published_policy(
        db, org.id, "Finding policy A"
    )
    second, _, _ = _published_policy(db, org.id, "Finding policy B")
    asset = _asset(db, org.id, "future-only.example.com")
    due = NOW + timedelta(days=7)
    finding = Finding(
        organization_id=org.id,
        asset_id=asset.id,
        title="Frozen SLA finding",
        severity="high",
        due_date=due,
        sla_policy_id=first.id,
        sla_policy_version_id=first_version.id,
        sla_rule_id=first_rule.id,
        sla_rule_key=uuid4(),
        sla_evaluated_at=NOW,
        sla_evaluation={"matched": True, "schema_version": 1},
    )
    db.add(finding)
    db.commit()
    finding_id = finding.id

    def snapshot():
        db.expire_all()
        row = db.get(Finding, finding_id)
        return (
            row.due_date,
            row.sla_policy_id,
            row.sla_policy_version_id,
            row.sla_rule_id,
            row.sla_rule_key,
            row.sla_evaluated_at,
            row.sla_evaluation,
        )

    before = snapshot()
    assert _put_default(client, headers, second.id).status_code == 200
    assert snapshot() == before
    assert _put_assign(client, headers, asset.id, second.id).status_code == 200
    assert snapshot() == before
    assert _delete_assign(client, headers, asset.id).status_code == 204
    assert snapshot() == before


# ── Slice 2 interplay ───────────────────────────────────────────────────────


def test_slice2_archive_and_deactivate_refused_while_assigned(
    client, admin, db
):
    org = admin["org"]
    headers = admin["headers"]
    archive_policy, _, _ = _published_policy(db, org.id, "Archive guard")
    deactivate_policy, _, _ = _published_policy(
        db, org.id, "Deactivate guard"
    )
    asset = _asset(db, org.id, "guards.example.com")

    assert (
        _put_assign(client, headers, asset.id, archive_policy.id).status_code
        == 200
    )
    archive = client.post(
        f"{BASE}/organizations/sla-policies/{archive_policy.id}/archive",
        headers=headers,
    )
    assert archive.status_code == 409, archive.text
    assert _error_code(archive) == "sla_policy_in_use"

    assert (
        _put_assign(client, headers, asset.id, deactivate_policy.id).status_code
        == 200
    )
    deactivate = client.post(
        f"{BASE}/organizations/sla-policies/{deactivate_policy.id}/deactivate",
        headers=headers,
    )
    assert deactivate.status_code == 409, deactivate.text
    assert _error_code(deactivate) == "sla_policy_in_use"

    # Unassigning frees both policies for retirement.
    assert _delete_assign(client, headers, asset.id).status_code == 204
    deactivate_ok = client.post(
        f"{BASE}/organizations/sla-policies/{deactivate_policy.id}/deactivate",
        headers=headers,
    )
    assert deactivate_ok.status_code == 200, deactivate_ok.text
    archive_ok = client.post(
        f"{BASE}/organizations/sla-policies/{archive_policy.id}/archive",
        headers=headers,
    )
    assert archive_ok.status_code == 200, archive_ok.text


# ── RBAC / step-up / tenant isolation ───────────────────────────────────────


def test_default_and_assignment_require_rbac_and_stepup(
    client, admin, db
):
    org = admin["org"]
    policy, _, _ = _published_policy(db, org.id, "RBAC policy")
    asset = _asset(db, org.id, "rbac-asset.example.com")
    _make_user(db, org.id, "sla4viewer", "viewer")
    _make_user(db, org.id, "sla4analyst", "analyst")

    for username in ("sla4viewer", "sla4analyst"):
        headers = _login(client, username)
        assert _put_default(client, headers, policy.id).status_code == 403
        assert _put_assign(client, headers, asset.id, policy.id).status_code == 403
        assert _delete_assign(client, headers, asset.id).status_code == 403

    # Admin without a fresh step-up marker is refused.
    no_stepup = _login(client, "sla4admin")
    refused = _put_default(client, no_stepup, policy.id)
    assert refused.status_code == 403, refused.text
    assert _error_code(refused) == "step_up_required"
    refused_assign = _put_assign(client, no_stepup, asset.id, policy.id)
    assert refused_assign.status_code == 403, refused_assign.text
    refused_delete = _delete_assign(client, no_stepup, asset.id)
    assert refused_delete.status_code == 403, refused_delete.text

    # With step-up the same admin succeeds.
    _stepup(client, no_stepup)
    assert _put_default(client, no_stepup, policy.id).status_code == 200
    assert _put_assign(client, no_stepup, asset.id, policy.id).status_code == 200
    assert _delete_assign(client, no_stepup, asset.id).status_code == 204


def test_tenant_isolation_for_default_and_assignment(
    client, db, org_factory
):
    _a_org, _a_user = org_factory(
        "SLA Tenant A", "sla4tenanta", "sla4ta@example.com"
    )
    b_org, _b_user = org_factory(
        "SLA Tenant B", "sla4tenantb", "sla4tb@example.com"
    )
    a_headers = _login(client, "sla4tenanta")
    _stepup(client, a_headers)

    b_policy, _, _ = _published_policy(db, b_org.id, "B policy")
    b_asset = _asset(db, b_org.id, "tenant-b.example.com")
    db.add(
        SlaPolicyAssignment(
            organization_id=b_org.id,
            asset_id=b_asset.id,
            policy_id=b_policy.id,
        )
    )
    b_org.default_sla_policy_id = b_policy.id
    db.commit()

    # A cannot point its default at B's policy (identical 404).
    assert _put_default(client, a_headers, b_policy.id).status_code == 404
    # A cannot assign B's policy to its own asset.
    a_asset = _asset(db, _a_org.id, "tenant-a.example.com")
    cross_policy = _put_assign(client, a_headers, a_asset.id, b_policy.id)
    assert cross_policy.status_code == 409, cross_policy.text
    assert _error_code(cross_policy) == "sla_cross_tenant_assignment"
    # A cannot touch B's asset at all.
    assert _put_assign(
        client, a_headers, b_asset.id, b_policy.id
    ).status_code == 404
    assert _delete_assign(client, a_headers, b_asset.id).status_code == 404

    db.expire_all()
    assert db.get(Organization, b_org.id).default_sla_policy_id == b_policy.id
    b_assignment = (
        db.query(SlaPolicyAssignment)
        .filter(SlaPolicyAssignment.asset_id == b_asset.id)
        .one()
    )
    assert b_assignment.policy_id == b_policy.id


# ── races: assignment vs archive / deactivate ───────────────────────────────


def _session_factory():
    engine = create_engine(settings.database_url, poolclass=NullPool)
    return engine, sessionmaker(bind=engine)


def _principal(org_id: int, user_id: int, username: str):
    from app.api.deps import Principal
    from app.core.permissions import ROLE_PERMISSIONS

    user = SimpleNamespace(
        id=user_id, username=username, organization_id=org_id
    )
    return Principal(
        user=user, via="jwt", permissions=ROLE_PERMISSIONS["admin"]
    )


def _run_pair(worker_a, worker_b, *, timeout: float = 15.0):
    barrier = threading.Barrier(2)
    results: list[str] = []

    def wrap(fn):
        def inner():
            barrier.wait(timeout=5)
            results.append(fn())
        return inner

    threads = [
        threading.Thread(target=wrap(worker_a)),
        threading.Thread(target=wrap(worker_b)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=timeout)
    assert not any(thread.is_alive() for thread in threads)
    return results


def test_race_assign_versus_archive_one_wins(client, admin, db):
    from app.api.v1.sla_policies import (
        archive_sla_policy,
        assign_asset_sla_policy,
    )
    from app.core.errors import ConflictError
    from schemas.sla_policy import SlaAssignmentRequest

    org = admin["org"]
    policy, _, _ = _published_policy(db, org.id, "Race archive")
    asset = _asset(db, org.id, "race-archive.example.com")
    principal = _principal(org.id, admin["user"].id, "sla4admin")
    engine, Session = _session_factory()

    def assign_worker():
        session = Session()
        try:
            asyncio.run(
                assign_asset_sla_policy(
                    asset.id,
                    None,
                    SlaAssignmentRequest(policy_id=policy.id),
                    session,
                    principal,
                    None,
                )
            )
            return "assign_ok"
        except ConflictError as exc:
            return f"assign_{exc.code}"
        finally:
            session.close()

    def archive_worker():
        session = Session()
        try:
            asyncio.run(
                archive_sla_policy(
                    policy.id, None, session, principal, None
                )
            )
            return "archive_ok"
        except ConflictError as exc:
            return f"archive_{exc.code}"
        finally:
            session.close()

    try:
        results = _run_pair(assign_worker, archive_worker)
    finally:
        engine.dispose()

    assert sum(result.endswith("_ok") for result in results) == 1, results
    assert sorted(results) in (
        ["archive_ok", "assign_sla_not_active"],
        ["archive_sla_policy_in_use", "assign_ok"],
    ), results

    db.expire_all()
    archived = db.get(SlaPolicy, policy.id).archived_at is not None
    assigned = (
        db.query(SlaPolicyAssignment)
        .filter(SlaPolicyAssignment.asset_id == asset.id)
        .count()
        == 1
    )
    assert archived is not assigned


def test_race_assign_versus_deactivate_one_wins(client, admin, db):
    from app.api.v1.sla_policies import (
        assign_asset_sla_policy,
        deactivate_sla_policy,
    )
    from app.core.errors import ConflictError
    from schemas.sla_policy import SlaAssignmentRequest

    org = admin["org"]
    policy, _, _ = _published_policy(db, org.id, "Race deactivate")
    asset = _asset(db, org.id, "race-deactivate.example.com")
    principal = _principal(org.id, admin["user"].id, "sla4admin")
    engine, Session = _session_factory()

    def assign_worker():
        session = Session()
        try:
            asyncio.run(
                assign_asset_sla_policy(
                    asset.id,
                    None,
                    SlaAssignmentRequest(policy_id=policy.id),
                    session,
                    principal,
                    None,
                )
            )
            return "assign_ok"
        except ConflictError as exc:
            return f"assign_{exc.code}"
        finally:
            session.close()

    def deactivate_worker():
        session = Session()
        try:
            asyncio.run(
                deactivate_sla_policy(
                    policy.id, None, session, principal, None
                )
            )
            return "deactivate_ok"
        except ConflictError as exc:
            return f"deactivate_{exc.code}"
        finally:
            session.close()

    try:
        results = _run_pair(assign_worker, deactivate_worker)
    finally:
        engine.dispose()

    assert sum(result.endswith("_ok") for result in results) == 1, results
    assert sorted(results) in (
        ["assign_sla_not_active", "deactivate_ok"],
        ["assign_ok", "deactivate_sla_policy_in_use"],
    ), results

    db.expire_all()
    reactivated = db.get(SlaPolicy, policy.id).active_version_id is not None
    assigned = (
        db.query(SlaPolicyAssignment)
        .filter(SlaPolicyAssignment.asset_id == asset.id)
        .count()
        == 1
    )
    assert reactivated is assigned
