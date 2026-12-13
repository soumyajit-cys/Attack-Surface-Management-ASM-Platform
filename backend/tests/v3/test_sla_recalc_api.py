"""Phase 4b.5 Slice 6: recalculation HTTP surface.

POST creates a run (ORG_MANAGE + step-up, 202) and GET exposes org-scoped
status/counts (FINDING_READ). Foreign asset/policy/run ids are identical 404s.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from models import (
    Asset,
    AuditLog,
    Finding,
    Organization,
    SlaPolicy,
    SlaPolicyRule,
    SlaPolicyVersion,
    User,
)
from services.findings.sla_recalc import create_run

BASE = "/api/v1/organizations/sla-recalculations"
UTC = timezone.utc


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


def _user(db, org, username: str, role: str = "viewer"):
    from auth.security import hash_password

    user = User(
        organization_id=org.id,
        username=username,
        email=f"{username}@example.com",
        password_hash=hash_password("password123"),
        role=role,
    )
    db.add(user)
    db.commit()
    return user


def _asset(db, org, name="asset") -> Asset:
    asset = Asset(organization_id=org.id, name=name)
    db.add(asset)
    db.commit()
    return asset


def _finding(db, org, asset, severity="high") -> Finding:
    finding = Finding(
        organization_id=org.id,
        asset_id=asset.id,
        title="api finding",
        severity=severity,
        category="test",
        dedupe_key=f"api-{uuid.uuid4().hex}",
        status="open",
        version=1,
        first_seen_at=datetime.now(UTC) - timedelta(days=1),
        created_at=datetime.now(UTC) - timedelta(days=1),
    )
    db.add(finding)
    db.commit()
    return finding


def _policy(db, org, name="Foreign policy") -> SlaPolicy:
    policy = SlaPolicy(organization_id=org.id, name=name)
    db.add(policy)
    db.flush()
    version = SlaPolicyVersion(
        policy_id=policy.id,
        version_number=1,
        status="published",
        edit_version=1,
        published_at=datetime.now(UTC),
    )
    db.add(version)
    db.flush()
    db.add(
        SlaPolicyRule(
            policy_version_id=version.id,
            rule_key=uuid.uuid4(),
            priority=10,
            is_enabled=True,
            duration_days=14,
            conditions={
                "schema_version": 1,
                "conditions": [
                    {"field": "severity", "op": "eq", "value": "high"}
                ],
            },
        )
    )
    db.flush()
    policy.active_version_id = version.id
    db.commit()
    return policy


@pytest.fixture()
def api(client, db, org_factory):
    org, user = org_factory(
        "recalc-api-org", "recalcadmin", "recalcadmin@example.com"
    )
    headers = _login(client, "recalcadmin")
    _stepup(client, headers)
    return {"org": org, "user": user, "headers": headers, "db": db, "client": client}


def _make_run(db, org, **kwargs):
    run = create_run(db, organization_id=org.id, mode="backfill", **kwargs)
    db.commit()
    return run


def test_start_returns_202_and_status_exposes_counts(api):
    client = api["client"]
    db = api["db"]
    asset = _asset(db, api["org"])
    _finding(db, api["org"], asset)

    response = client.post(
        BASE, json={"mode": "backfill"}, headers=api["headers"]
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["mode"] == "backfill"
    assert body["dry_run"] is False
    assert body["id"]

    run_id = body["id"]
    status = client.get(f"{BASE}/{run_id}", headers=api["headers"])
    assert status.status_code == 200, status.text
    payload = status.json()
    assert payload["status"] == "completed"
    assert payload["scanned"] == 1
    assert payload["written"] == 1

    db.expire_all()
    actions = {
        row.action
        for row in db.query(AuditLog)
        .filter(
            AuditLog.organization_id == api["org"].id,
            AuditLog.action.in_(
                (
                    "sla_policy.recalculation_requested",
                    "sla_policy.recalculation_completed",
                )
            ),
        )
        .all()
    }
    assert actions == {
        "sla_policy.recalculation_requested",
        "sla_policy.recalculation_completed",
    }


def test_dry_run_endpoint_counts_and_writes_nothing(api):
    client = api["client"]
    db = api["db"]
    asset = _asset(db, api["org"])
    finding = _finding(db, api["org"], asset)

    response = client.post(
        BASE,
        json={"mode": "backfill", "dry_run": True},
        headers=api["headers"],
    )
    assert response.status_code == 202, response.text
    run_id = response.json()["id"]

    db.expire_all()
    db.refresh(finding)
    assert finding.due_date is None
    assert finding.sla_evaluated_at is None

    payload = client.get(f"{BASE}/{run_id}", headers=api["headers"]).json()
    assert payload["would_set"] == 1
    assert payload["written"] == 0


def test_foreign_asset_policy_and_run_are_404(api):
    client = api["client"]
    db = api["db"]
    org_a = api["org"]

    org_b = Organization(name="recalc-api-org-b")
    db.add(org_b)
    db.commit()
    foreign_asset = _asset(db, org_b, "foreign")
    foreign_policy = _policy(db, org_b)
    foreign_run = _make_run(db, org_b)

    asset_response = client.post(
        BASE,
        json={"mode": "backfill", "asset_id": foreign_asset.id},
        headers=api["headers"],
    )
    assert asset_response.status_code == 404, asset_response.text
    assert asset_response.json()["error"]["code"] == "asset_not_found"

    policy_response = client.post(
        BASE,
        json={"mode": "recalculate", "policy_id": foreign_policy.id},
        headers=api["headers"],
    )
    assert policy_response.status_code == 404, policy_response.text
    assert (
        policy_response.json()["error"]["code"] == "sla_policy_not_found"
    )

    status_response = client.get(
        f"{BASE}/{foreign_run.id}", headers=api["headers"]
    )
    assert status_response.status_code == 404
    assert (
        status_response.json()["error"]["code"] == "sla_recalc_not_found"
    )


def test_viewer_can_read_status_but_not_start(api):
    client = api["client"]
    db = api["db"]
    org = api["org"]
    _user(db, org, "recalcviewer", role="viewer")
    viewer_headers = _login(client, "recalcviewer")

    run = _make_run(db, org)
    get_response = client.get(f"{BASE}/{run.id}", headers=viewer_headers)
    assert get_response.status_code == 200, get_response.text

    post_response = client.post(
        BASE, json={"mode": "backfill"}, headers=viewer_headers
    )
    assert post_response.status_code == 403


def test_start_requires_step_up(api):
    client = api["client"]
    db = api["db"]
    org = Organization(name="recalc-no-stepup")
    db.add(org)
    db.flush()
    from auth.security import hash_password

    user = User(
        organization_id=org.id,
        username="nostepup",
        email="nostepup@example.com",
        password_hash=hash_password("password123"),
        role="admin",
    )
    db.add(user)
    db.commit()

    headers = _login(client, "nostepup")
    response = client.post(
        BASE, json={"mode": "backfill"}, headers=headers
    )
    assert response.status_code == 403, response.text
    assert response.json()["error"]["code"] == "step_up_required"


def test_second_request_while_active_is_409(api):
    client = api["client"]
    db = api["db"]
    _make_run(db, api["org"])

    response = client.post(
        BASE, json={"mode": "backfill"}, headers=api["headers"]
    )
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "sla_recalc_in_progress"


def test_scope_conflict_rejected(api):
    client = api["client"]
    db = api["db"]
    asset = _asset(db, api["org"])
    policy = _policy(db, api["org"], name="Local policy")

    response = client.post(
        BASE,
        json={
            "mode": "recalculate",
            "asset_id": asset.id,
            "policy_id": policy.id,
        },
        headers=api["headers"],
    )
    assert response.status_code == 422, response.text
    assert response.json()["error"]["code"] == "sla_recalc_scope_conflict"
