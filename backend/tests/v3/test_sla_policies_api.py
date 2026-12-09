"""Phase 4b.5 Slice 2: SLA policy CRUD, versioning, publish/activate API.

All tests use the shared test database (metadata-created, no migration
triggers by default). Tests that need the migration's immutability triggers
install them from the Slice 1 revision and drop them before cleanup.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from sqlalchemy import text

from app.core.errors import AppError

BASE = "/api/v1/organizations/sla-policies"
MIGRATION_PATH = (
    Path(__file__).resolve().parents[2]
    / "migrations"
    / "versions"
    / "20261206_0001-b7c8d9e0f1a2_phase4b5_sla_policy_schema.py"
)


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


@pytest.fixture()
def admin(client, db, org_factory):
    org, user = org_factory("SLA API Org", "slaadmin", "slaadmin@example.com")
    headers = _login(client, "slaadmin")
    _stepup(client, headers)
    return {"org": org, "user": user, "headers": headers, "db": db}


def _create(client, headers, name: str = "Policy") -> dict:
    response = client.post(BASE, json={"name": name}, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()


def _rule(
    priority: int = 10,
    severity: str = "critical",
    duration: int = 7,
    enabled: bool = True,
    *,
    conditions: dict | None = None,
    rule_key: str | None = None,
) -> dict:
    payload = {
        "priority": priority,
        "is_enabled": enabled,
        "duration_days": duration,
        "conditions": conditions
        if conditions is not None
        else {
            "schema_version": 1,
            "conditions": [
                {"field": "severity", "op": "eq", "value": severity}
            ],
        },
    }
    if rule_key is not None:
        payload["rule_key"] = rule_key
    return payload


def _if_match(value: int | str | None) -> dict[str, str]:
    if value is None:
        return {}
    quoted = f'"{value}"' if isinstance(value, int) else value
    return {"If-Match": quoted}


def _put_rules(
    client, headers, policy_id: int, version_id: int, rules, if_match
):
    return client.put(
        f"{BASE}/{policy_id}/versions/{version_id}/rules",
        json={"rules": rules},
        headers={**headers, **_if_match(if_match)},
    )


def _publish(client, headers, policy_id, version_id, if_match):
    return client.post(
        f"{BASE}/{policy_id}/versions/{version_id}/publish",
        headers={**headers, **_if_match(if_match)},
    )


def _load_trigger_sql() -> str:
    spec = importlib.util.spec_from_file_location(
        "phase4b5_sla_migration_for_tests", MIGRATION_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.TRIGGER_SQL


DROP_TRIGGERS_SQL = """
DROP TRIGGER IF EXISTS trg_sla_rules_immutable ON sla_policy_rules;
DROP TRIGGER IF EXISTS trg_sla_versions_immutable ON sla_policy_versions;
DROP FUNCTION IF EXISTS sla_rules_immutable();
DROP FUNCTION IF EXISTS sla_versions_immutable();
"""


@pytest.fixture()
def sla_triggers(db):
    db.connection().exec_driver_sql(
        _load_trigger_sql(), execution_options={"no_parameters": True}
    )
    db.commit()
    try:
        yield
    finally:
        db.connection().exec_driver_sql(
            DROP_TRIGGERS_SQL, execution_options={"no_parameters": True}
        )
        db.commit()


def _new_user(db, org_id: int, username: str, role: str):
    from auth.security import hash_password
    from models import User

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


# ── policy CRUD ─────────────────────────────────────────────────────────────


def test_policy_crud_archive_and_name_reuse(client, admin):
    headers = admin["headers"]
    created = _create(client, headers, "My Policy")
    policy_id = created["policy"]["id"]
    draft_id = created["draft"]["id"]
    assert created["draft"]["status"] == "draft"
    assert created["draft"]["edit_version"] == 1

    # Case-insensitive uniqueness, including surrounding whitespace.
    conflict = client.post(BASE, json={"name": "  my policy  "}, headers=headers)
    assert conflict.status_code == 409, conflict.text
    assert conflict.json()["error"]["code"] == "sla_policy_name_conflict"

    listed = client.get(BASE, headers=headers)
    assert listed.status_code == 200
    assert any(item["id"] == policy_id for item in listed.json())

    detail = client.get(f"{BASE}/{policy_id}", headers=headers)
    assert detail.status_code == 200
    assert [v["id"] for v in detail.json()["versions"]] == [draft_id]

    patched = client.patch(
        f"{BASE}/{policy_id}",
        json={"name": "Renamed", "description": "renamed policy"},
        headers=headers,
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["name"] == "Renamed"
    assert patched.json()["description"] == "renamed policy"

    archived = client.post(f"{BASE}/{policy_id}/archive", headers=headers)
    assert archived.status_code == 200, archived.text
    assert archived.json()["archived_at"] is not None

    again = client.post(f"{BASE}/{policy_id}/archive", headers=headers)
    assert again.status_code == 409
    assert again.json()["error"]["code"] == "sla_policy_already_archived"

    default_list = client.get(BASE, headers=headers)
    assert all(item["id"] != policy_id for item in default_list.json())
    archived_list = client.get(
        f"{BASE}?include_archived=true", headers=headers
    )
    assert any(item["id"] == policy_id for item in archived_list.json())

    # Reusing an archived name is allowed (partial unique index).
    reused = _create(client, headers, "renamed")
    assert reused["policy"]["name"] == "renamed"


# ── condition validation ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "conditions",
    [
        {
            "schema_version": 1,
            "conditions": [
                {"field": "environment", "op": "eq", "value": "prod"}
            ],
        },
        {
            "schema_version": 1,
            "conditions": [
                {"field": "severity", "op": "gt", "value": "high"}
            ],
        },
        {
            "schema_version": 1,
            "conditions": [
                {"field": "cvss_score", "op": "eq", "value": 9.0}
            ],
        },
        {
            "schema_version": 1,
            "conditions": [
                {"field": "cve_present", "op": "eq", "value": True}
            ],
        },
        {
            "schema_version": 1,
            "conditions": [
                {"field": "confidence", "op": "eq", "value": 0.9}
            ],
        },
        {
            "schema_version": 1,
            "conditions": [
                {"field": "exposure", "op": "eq", "value": "internet"}
            ],
        },
        {
            "schema_version": 1,
            "conditions": [
                {"field": "criticality", "op": "eq", "value": "dev"}
            ],
        },
        {
            "schema_version": 1,
            "conditions": [
                {"field": "category", "op": "eq", "value": "bogus"}
            ],
        },
        {
            "schema_version": 1,
            "conditions": [
                {"field": "severity", "op": "eq", "value": "urgent"}
            ],
        },
        {
            "schema_version": 1,
            "conditions": [
                {"field": "severity", "op": "eq", "value": "high", "x": 1}
            ],
        },
        {"schema_version": 2, "conditions": []},
        {"schema_version": 1, "conditions": "not-a-list"},
        {"schema_version": 1, "conditions": [], "extra": True},
    ],
)
def test_condition_validation_rejects(client, admin, conditions):
    created = _create(client, admin["headers"])
    response = _put_rules(
        client,
        admin["headers"],
        created["policy"]["id"],
        created["draft"]["id"],
        [_rule(conditions=conditions)],
        1,
    )
    assert response.status_code == 422, response.text
    assert response.json()["error"]["code"] == "sla_invalid_condition"


def test_condition_validation_accepts_allowlist(client, admin):
    created = _create(client, admin["headers"])
    rules = [
        _rule(
            priority=10,
            conditions={
                "schema_version": 1,
                "conditions": [
                    {"field": "severity", "op": "eq", "value": "critical"}
                ],
            },
        ),
        _rule(
            priority=20,
            conditions={
                "schema_version": 1,
                "conditions": [
                    {
                        "field": "category",
                        "op": "in",
                        "value": ["tls", "general"],
                    }
                ],
            },
        ),
        _rule(
            priority=30,
            conditions={"schema_version": 1, "conditions": []},
        ),
    ]
    response = _put_rules(
        client,
        admin["headers"],
        created["policy"]["id"],
        created["draft"]["id"],
        rules,
        1,
    )
    assert response.status_code == 200, response.text
    assert len(response.json()["rules"]) == 3


# ── rules / reorder / If-Match ──────────────────────────────────────────────


def test_duplicate_priority_rejected(client, admin):
    created = _create(client, admin["headers"])
    response = _put_rules(
        client,
        admin["headers"],
        created["policy"]["id"],
        created["draft"]["id"],
        [_rule(priority=10), _rule(priority=10, severity="high")],
        1,
    )
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "sla_priority_duplicate"


def test_reorder_valid_duplicate_missing_foreign(client, admin):
    headers = admin["headers"]
    created = _create(client, headers)
    policy_id = created["policy"]["id"]
    version_id = created["draft"]["id"]

    put = _put_rules(
        client,
        headers,
        policy_id,
        version_id,
        [
            _rule(priority=10, severity="critical"),
            _rule(priority=20, severity="high"),
            _rule(priority=30, severity="medium"),
        ],
        1,
    )
    assert put.status_code == 200, put.text
    rule_ids = [rule["id"] for rule in put.json()["rules"]]

    reorder_url = f"{BASE}/{policy_id}/versions/{version_id}/rules:reorder"

    valid = client.put(
        reorder_url,
        json={"ordered_rule_ids": [rule_ids[2], rule_ids[0], rule_ids[1]]},
        headers={**headers, **_if_match(2)},
    )
    assert valid.status_code == 200, valid.text
    priorities = {rule["id"]: rule["priority"] for rule in valid.json()["rules"]}
    assert priorities == {
        rule_ids[2]: 10,
        rule_ids[0]: 20,
        rule_ids[1]: 30,
    }

    duplicate = client.put(
        reorder_url,
        json={"ordered_rule_ids": [rule_ids[0], rule_ids[0], rule_ids[1]]},
        headers={**headers, **_if_match(3)},
    )
    assert duplicate.status_code == 422, duplicate.text
    assert duplicate.json()["error"]["code"] == "sla_invalid_reorder"

    missing = client.put(
        reorder_url,
        json={"ordered_rule_ids": [rule_ids[0], rule_ids[1]]},
        headers={**headers, **_if_match(3)},
    )
    assert missing.status_code == 422, missing.text
    assert missing.json()["error"]["code"] == "sla_invalid_reorder"

    other = _create(client, headers, "Foreign reorder policy")
    other_put = _put_rules(
        client,
        headers,
        other["policy"]["id"],
        other["draft"]["id"],
        [_rule(priority=10)],
        1,
    )
    assert other_put.status_code == 200, other_put.text
    foreign_id = other_put.json()["rules"][0]["id"]
    foreign = client.put(
        reorder_url,
        json={"ordered_rule_ids": [rule_ids[0], rule_ids[1], foreign_id]},
        headers={**headers, **_if_match(3)},
    )
    assert foreign.status_code == 422, foreign.text
    assert foreign.json()["error"]["code"] == "sla_invalid_reorder"

    stale = client.put(
        reorder_url,
        json={"ordered_rule_ids": [rule_ids[0], rule_ids[1], rule_ids[2]]},
        headers={**headers, **_if_match(999)},
    )
    assert stale.status_code == 409, stale.text
    assert stale.json()["error"]["code"] == "sla_version_conflict"

    absent = client.put(
        reorder_url,
        json={"ordered_rule_ids": [rule_ids[0], rule_ids[1], rule_ids[2]]},
        headers=headers,
    )
    assert absent.status_code == 428, absent.text
    assert absent.json()["error"]["code"] == "precondition_required"


def test_if_match_required_and_stale_on_every_draft_mutation(client, admin):
    headers = admin["headers"]
    created = _create(client, headers)
    policy_id = created["policy"]["id"]
    version_id = created["draft"]["id"]
    put = _put_rules(
        client, headers, policy_id, version_id, [_rule()], 1
    )
    assert put.status_code == 200, put.text
    rule_id = put.json()["rules"][0]["id"]

    cases = [
        (
            "rules-put",
            {"method": "put", "url": f"{BASE}/{policy_id}/versions/{version_id}/rules",
             "json": {"rules": [_rule()]}},
        ),
        (
            "rule-delete",
            {"method": "delete", "url": f"{BASE}/{policy_id}/versions/{version_id}/rules/{rule_id}",
             "json": None},
        ),
        (
            "reorder",
            {"method": "put", "url": f"{BASE}/{policy_id}/versions/{version_id}/rules:reorder",
             "json": {"ordered_rule_ids": [rule_id]}},
        ),
        (
            "version-patch",
            {"method": "patch", "url": f"{BASE}/{policy_id}/versions/{version_id}",
             "json": {"notes": "x"}},
        ),
        (
            "publish",
            {"method": "post", "url": f"{BASE}/{policy_id}/versions/{version_id}/publish",
             "json": None},
        ),
    ]

    for name, case in cases:
        missing = client.request(
            case["method"], case["url"], json=case["json"], headers=headers
        )
        assert missing.status_code == 428, f"{name}: {missing.text}"
        assert missing.json()["error"]["code"] == "precondition_required"

        stale = client.request(
            case["method"],
            case["url"],
            json=case["json"],
            headers={**headers, **_if_match(999)},
        )
        assert stale.status_code == 409, f"{name}: {stale.text}"
        assert stale.json()["error"]["code"] == "sla_version_conflict"


# ── publish / versioning ────────────────────────────────────────────────────


def test_publish_freeze_and_new_draft(client, admin):
    headers = admin["headers"]
    created = _create(client, headers)
    policy_id = created["policy"]["id"]
    version_id = created["draft"]["id"]

    put = _put_rules(
        client,
        headers,
        policy_id,
        version_id,
        [_rule(priority=10), _rule(priority=20, severity="high")],
        1,
    )
    assert put.status_code == 200, put.text
    assert put.headers.get("etag") == '"2"'
    original_keys = {rule["rule_key"] for rule in put.json()["rules"]}

    published = _publish(client, headers, policy_id, version_id, 2)
    assert published.status_code == 200, published.text
    assert published.json()["status"] == "published"
    assert published.json()["published_at"] is not None
    assert published.json()["edit_version"] == 3
    assert published.headers.get("etag") == '"3"'

    frozen_rules = _put_rules(
        client, headers, policy_id, version_id, [_rule()], 3
    )
    assert frozen_rules.status_code == 409, frozen_rules.text
    assert frozen_rules.json()["error"]["code"] == "sla_version_published_immutable"

    frozen_meta = client.patch(
        f"{BASE}/{policy_id}/versions/{version_id}",
        json={"notes": "no"},
        headers={**headers, **_if_match(3)},
    )
    assert frozen_meta.status_code == 409, frozen_meta.text
    assert frozen_meta.json()["error"]["code"] == "sla_version_published_immutable"

    republish = _publish(client, headers, policy_id, version_id, 3)
    assert republish.status_code == 409, republish.text

    new_draft = client.post(
        f"{BASE}/{policy_id}/versions",
        json={"from_version_id": version_id},
        headers=headers,
    )
    assert new_draft.status_code == 201, new_draft.text
    assert new_draft.json()["version_number"] == 2
    assert new_draft.json()["edit_version"] == 1
    assert {rule["rule_key"] for rule in new_draft.json()["rules"]} == original_keys
    assert new_draft.headers.get("etag") == '"1"'

    second = client.post(
        f"{BASE}/{policy_id}/versions", json={}, headers=headers
    )
    assert second.status_code == 409, second.text
    assert second.json()["error"]["code"] == "sla_version_conflict"

    old = client.get(
        f"{BASE}/{policy_id}/versions/{version_id}", headers=headers
    )
    assert old.status_code == 200
    assert old.json()["status"] == "published"

    versions = client.get(f"{BASE}/{policy_id}/versions", headers=headers)
    assert versions.status_code == 200
    assert [v["version_number"] for v in versions.json()] == [2, 1]

    draft_get = client.get(
        f"{BASE}/{policy_id}/versions/{new_draft.json()['id']}", headers=headers
    )
    assert draft_get.status_code == 200
    assert draft_get.headers.get("etag") == '"1"'


def test_empty_publish_rejected(client, admin):
    headers = admin["headers"]
    created = _create(client, headers)
    policy_id = created["policy"]["id"]
    version_id = created["draft"]["id"]

    empty = _publish(client, headers, policy_id, version_id, 1)
    assert empty.status_code == 422, empty.text
    assert empty.json()["error"]["code"] == "sla_no_rules"

    disabled = _put_rules(
        client,
        headers,
        policy_id,
        version_id,
        [_rule(enabled=False)],
        1,
    )
    assert disabled.status_code == 200, disabled.text

    still_empty = _publish(client, headers, policy_id, version_id, 2)
    assert still_empty.status_code == 422, still_empty.text
    assert still_empty.json()["error"]["code"] == "sla_no_rules"


# ── activation ──────────────────────────────────────────────────────────────


def test_activation_rollback_and_wrong_versions(client, admin, db):
    headers = admin["headers"]
    created = _create(client, headers)
    policy_id = created["policy"]["id"]
    v1 = created["draft"]["id"]
    put = _put_rules(client, headers, policy_id, v1, [_rule()], 1)
    assert put.status_code == 200, put.text
    published = _publish(client, headers, policy_id, v1, 2)
    assert published.status_code == 200, published.text

    activated = client.post(
        f"{BASE}/{policy_id}/activate",
        json={"version_id": v1},
        headers=headers,
    )
    assert activated.status_code == 200, activated.text
    assert activated.json()["active_version_id"] == v1

    v2_response = client.post(
        f"{BASE}/{policy_id}/versions",
        json={"from_version_id": v1},
        headers=headers,
    )
    assert v2_response.status_code == 201, v2_response.text
    v2 = v2_response.json()["id"]
    published_v2 = _publish(client, headers, policy_id, v2, 1)
    assert published_v2.status_code == 200, published_v2.text
    activated_v2 = client.post(
        f"{BASE}/{policy_id}/activate",
        json={"version_id": v2},
        headers=headers,
    )
    assert activated_v2.status_code == 200, activated_v2.text
    assert activated_v2.json()["active_version_id"] == v2

    rollback = client.post(
        f"{BASE}/{policy_id}/activate",
        json={"version_id": v1},
        headers=headers,
    )
    assert rollback.status_code == 200, rollback.text
    assert rollback.json()["active_version_id"] == v1

    from models import AuditLog

    db.expire_all()
    audit = (
        db.query(AuditLog)
        .filter(
            AuditLog.organization_id == admin["org"].id,
            AuditLog.action == "sla_policy.activated",
        )
        .order_by(AuditLog.id.desc())
        .first()
    )
    assert audit is not None
    assert json.loads(audit.details)["rollback"] is True

    # A draft cannot be activated.
    v3_response = client.post(
        f"{BASE}/{policy_id}/versions", json={}, headers=headers
    )
    assert v3_response.status_code == 201, v3_response.text
    v3 = v3_response.json()["id"]
    draft_activation = client.post(
        f"{BASE}/{policy_id}/activate",
        json={"version_id": v3},
        headers=headers,
    )
    assert draft_activation.status_code == 409, draft_activation.text
    assert draft_activation.json()["error"]["code"] == "sla_not_published"

    # Another policy's published version is refused.
    other = _create(client, headers, "Other policy")
    other_v = other["draft"]["id"]
    assert _put_rules(
        client, headers, other["policy"]["id"], other_v, [_rule()], 1
    ).status_code == 200
    assert _publish(
        client, headers, other["policy"]["id"], other_v, 2
    ).status_code == 200
    wrong_policy = client.post(
        f"{BASE}/{policy_id}/activate",
        json={"version_id": other_v},
        headers=headers,
    )
    assert wrong_policy.status_code == 409, wrong_policy.text
    assert wrong_policy.json()["error"]["code"] == "sla_wrong_policy"


def test_activation_cross_org_returns_404(client, db, org_factory):
    org_a, _ = org_factory("Act A", "acta", "acta@example.com")
    org_b, _ = org_factory("Act B", "actb", "actb@example.com")
    a_headers = _login(client, "acta")
    b_headers = _login(client, "actb")
    _stepup(client, a_headers)
    _stepup(client, b_headers)

    a = _create(client, a_headers, "A policy")
    a_policy = a["policy"]["id"]
    b = _create(client, b_headers, "B policy")
    b_version = b["draft"]["id"]

    response = client.post(
        f"{BASE}/{a_policy}/activate",
        json={"version_id": b_version},
        headers=a_headers,
    )
    assert response.status_code == 404, response.text
    assert response.json()["error"]["code"] == "sla_policy_version_not_found"


# ── archive / deactivate guards ─────────────────────────────────────────────


def test_archive_and_deactivate_guards(client, admin, db):
    from models import Asset, Finding, Organization, SlaPolicyAssignment

    headers = admin["headers"]

    default_policy = _create(client, headers, "Default policy")
    org = db.get(Organization, admin["org"].id)
    org.default_sla_policy_id = default_policy["policy"]["id"]
    db.commit()

    archive_default = client.post(
        f"{BASE}/{default_policy['policy']['id']}/archive", headers=headers
    )
    assert archive_default.status_code == 409, archive_default.text
    assert archive_default.json()["error"]["code"] == "sla_policy_is_default"

    deactivate_default = client.post(
        f"{BASE}/{default_policy['policy']['id']}/deactivate", headers=headers
    )
    assert deactivate_default.status_code == 409, deactivate_default.text
    assert deactivate_default.json()["error"]["code"] == "sla_policy_is_default"

    referenced = _create(client, headers, "Referenced policy")
    asset = Asset(organization_id=admin["org"].id, name="sla-guard.example.com")
    db.add(asset)
    db.flush()
    finding = Finding(
        organization_id=admin["org"].id,
        asset_id=asset.id,
        title="SLA guard finding",
        severity="high",
        sla_policy_id=referenced["policy"]["id"],
    )
    db.add(finding)
    db.commit()

    archive_referenced = client.post(
        f"{BASE}/{referenced['policy']['id']}/archive", headers=headers
    )
    assert archive_referenced.status_code == 409, archive_referenced.text
    assert (
        archive_referenced.json()["error"]["code"]
        == "sla_policy_referenced_by_findings"
    )

    assigned = _create(client, headers, "Assigned policy")
    assignment = SlaPolicyAssignment(
        organization_id=admin["org"].id,
        asset_id=asset.id,
        policy_id=assigned["policy"]["id"],
    )
    db.add(assignment)
    db.commit()

    archive_assigned = client.post(
        f"{BASE}/{assigned['policy']['id']}/archive", headers=headers
    )
    assert archive_assigned.status_code == 409, archive_assigned.text
    assert archive_assigned.json()["error"]["code"] == "sla_policy_in_use"

    deactivate_assigned = client.post(
        f"{BASE}/{assigned['policy']['id']}/deactivate", headers=headers
    )
    assert deactivate_assigned.status_code == 409, deactivate_assigned.text
    assert deactivate_assigned.json()["error"]["code"] == "sla_policy_in_use"


# ── tenant isolation ────────────────────────────────────────────────────────


def test_tenant_isolation_for_all_sla_routes(client, db, org_factory):
    _org_a, _ = org_factory("Tenant A", "tenanta", "tenanta@example.com")
    _org_b, _ = org_factory("Tenant B", "tenantb", "tenantb@example.com")
    a = _login(client, "tenanta")
    b = _login(client, "tenantb")
    _stepup(client, a)
    _stepup(client, b)

    b_policy_data = _create(client, b, "Tenant B policy")
    b_policy = b_policy_data["policy"]["id"]
    b_version = b_policy_data["draft"]["id"]
    assert _put_rules(
        client, b, b_policy, b_version, [_rule()], 1
    ).status_code == 200
    b_rule = client.get(
        f"{BASE}/{b_policy}/versions/{b_version}", headers=b
    ).json()["rules"][0]["id"]

    a_policy_data = _create(client, a, "Tenant A policy")
    a_policy = a_policy_data["policy"]["id"]
    a_version = a_policy_data["draft"]["id"]

    id_requests = [
        ("get", f"{BASE}/{b_policy}", None, a),
        ("patch", f"{BASE}/{b_policy}", {"name": "hijack"}, a),
        ("post", f"{BASE}/{b_policy}/archive", None, a),
        ("get", f"{BASE}/{b_policy}/versions", None, a),
        ("post", f"{BASE}/{b_policy}/versions", {}, a),
        ("get", f"{BASE}/{a_policy}/versions/{b_version}", None, a),
        ("patch", f"{BASE}/{a_policy}/versions/{b_version}", {"notes": "x"}, a),
        ("put", f"{BASE}/{a_policy}/versions/{b_version}/rules",
         {"rules": []}, a),
        ("delete", f"{BASE}/{a_policy}/versions/{b_version}/rules/{b_rule}",
         None, a),
        ("put", f"{BASE}/{a_policy}/versions/{b_version}/rules:reorder",
         {"ordered_rule_ids": []}, a),
        ("post", f"{BASE}/{a_policy}/versions/{b_version}/publish", None, a),
        ("post", f"{BASE}/{a_policy}/activate", {"version_id": b_version}, a),
        ("post", f"{BASE}/{b_policy}/deactivate", None, a),
    ]
    for method, url, body, headers in id_requests:
        response = client.request(
            method.upper(), url, json=body, headers=headers
        )
        assert response.status_code == 404, (
            f"{method} {url}: {response.status_code} {response.text[:200]}"
        )
        assert "Tenant B" not in response.text


# ── DB error mapping ────────────────────────────────────────────────────────


def test_published_rule_trigger_maps_to_friendly_409(
    client, admin, sla_triggers
):
    from app.api.v1 import sla_policies as module

    headers = admin["headers"]
    created = _create(client, headers, "Trigger policy")
    policy_id = created["policy"]["id"]
    version_id = created["draft"]["id"]
    assert _put_rules(
        client, headers, policy_id, version_id, [_rule()], 1
    ).status_code == 200
    assert _publish(client, headers, policy_id, version_id, 2).status_code == 200

    with pytest.raises(AppError) as exc:
        with module._db_write(admin["db"]):
            admin["db"].execute(
                text(
                    "UPDATE sla_policy_rules "
                    "SET duration_days = duration_days + 1 "
                    "WHERE policy_version_id = :vid"
                ),
                {"vid": version_id},
            )
            admin["db"].flush()

    assert exc.value.status_code == 409
    assert exc.value.code == "sla_version_published_immutable"


def test_deferred_fk_violation_maps_to_friendly_409(client, admin):
    from app.api.v1 import sla_policies as module
    from models import SlaPolicy

    headers = admin["headers"]
    a = _create(client, headers, "FK policy A")
    b = _create(client, headers, "FK policy B")
    b_version = b["draft"]["id"]

    policy_a = admin["db"].get(SlaPolicy, a["policy"]["id"])
    policy_a.active_version_id = b_version

    with pytest.raises(AppError) as exc:
        with module._db_write(admin["db"]):
            admin["db"].flush()

    assert exc.value.status_code == 409
    assert exc.value.code in {"sla_wrong_policy", "sla_conflict"}


# ── audit ───────────────────────────────────────────────────────────────────


def test_audit_actions_are_recorded(client, admin, db):
    from models import AuditLog

    headers = admin["headers"]
    created = _create(client, headers, "Audit policy")
    policy_id = created["policy"]["id"]
    version_id = created["draft"]["id"]
    assert _put_rules(
        client, headers, policy_id, version_id, [_rule()], 1
    ).status_code == 200
    assert _publish(client, headers, policy_id, version_id, 2).status_code == 200
    assert client.post(
        f"{BASE}/{policy_id}/activate",
        json={"version_id": version_id},
        headers=headers,
    ).status_code == 200
    assert client.post(
        f"{BASE}/{policy_id}/deactivate", headers=headers
    ).status_code == 200
    assert client.post(
        f"{BASE}/{policy_id}/archive", headers=headers
    ).status_code == 200

    db.expire_all()
    rows = (
        db.query(AuditLog)
        .filter(AuditLog.organization_id == admin["org"].id)
        .all()
    )
    actions = {row.action for row in rows}
    assert {
        "sla_policy.created",
        "sla_policy.rules_updated",
        "sla_policy.version_published",
        "sla_policy.activated",
        "sla_policy.deactivated",
        "sla_policy.archived",
    } <= actions

    forbidden_keys = {"url", "password", "token", "secret", "webhook"}
    for row in rows:
        if not row.action.startswith("sla_policy."):
            continue
        details = json.loads(row.details or "{}")
        assert not (set(details) & forbidden_keys)


# ── RBAC + step-up ──────────────────────────────────────────────────────────


def test_rbac_and_stepup(client, db, org_factory):
    org, _ = org_factory("RBAC SLA", "slarbacadmin", "slarbacadmin@example.com")
    _new_user(db, org.id, "slarbacviewer", "viewer")
    _new_user(db, org.id, "slarbacanalyst", "analyst")

    admin_h = _login(client, "slarbacadmin")
    viewer_h = _login(client, "slarbacviewer")
    analyst_h = _login(client, "slarbacanalyst")

    # Admin without a step-up marker is refused.
    no_stepup = client.post(BASE, json={"name": "No step-up"}, headers=admin_h)
    assert no_stepup.status_code == 403, no_stepup.text
    assert no_stepup.json()["error"]["code"] == "step_up_required"

    # Viewer and analyst lack ORG_MANAGE.
    for headers in (viewer_h, analyst_h):
        denied = client.post(BASE, json={"name": "Denied"}, headers=headers)
        assert denied.status_code == 403, denied.text

    _stepup(client, admin_h)
    created = _create(client, admin_h, "RBAC policy")
    policy_id = created["policy"]["id"]

    for headers in (viewer_h, analyst_h, admin_h):
        assert client.get(BASE, headers=headers).status_code == 200
        assert client.get(f"{BASE}/{policy_id}", headers=headers).status_code == 200
        assert (
            client.get(
                f"{BASE}/{policy_id}/versions", headers=headers
            ).status_code
            == 200
        )

    # Viewer/analyst cannot mutate either.
    for headers in (viewer_h, analyst_h):
        assert (
            client.patch(
                f"{BASE}/{policy_id}", json={"name": "x"}, headers=headers
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"{BASE}/{policy_id}/archive", headers=headers
            ).status_code
            == 403
        )
