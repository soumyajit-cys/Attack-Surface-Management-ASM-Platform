"""Phase 4b.5 Slice 7: read-only SLA display additions.

Covers the pure ``sla_state`` truth table, finding list/detail response fields
and their query cost, asset effective-policy sources, policy summary badges,
tenant isolation, and stale-run recovery.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import event, text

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
from services.findings.sla import sla_state
from services.findings.sla_recalc import create_run

UTC = timezone.utc
BACKEND_ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_ROOT.parent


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


def _asset(db, org, name="asset") -> Asset:
    asset = Asset(organization_id=org.id, name=name)
    db.add(asset)
    db.commit()
    return asset


def _finding(
    db,
    org,
    asset,
    *,
    due_date=None,
    status="open",
    sla_evaluated_at=None,
    sla_policy_id=None,
    sla_policy_version_id=None,
    sla_evaluation=None,
    severity="high",
) -> Finding:
    finding = Finding(
        organization_id=org.id,
        asset_id=asset.id,
        title=f"finding-{org.id}-{asset.id}-{status}",
        severity=severity,
        category="test",
        dedupe_key=f"k-{org.id}-{asset.id}-{status}-{due_date}-{sla_policy_id}",
        status=status,
        version=1,
        first_seen_at=datetime.now(UTC) - timedelta(days=2),
        created_at=datetime.now(UTC) - timedelta(days=2),
        due_date=due_date,
        sla_evaluated_at=sla_evaluated_at,
        sla_policy_id=sla_policy_id,
        sla_policy_version_id=sla_policy_version_id,
        sla_evaluation=sla_evaluation,
    )
    db.add(finding)
    db.commit()
    return finding


def _policy(
    db,
    org,
    name="Policy",
    *,
    publish=True,
    activate=True,
    duration=14,
) -> SlaPolicy:
    policy = SlaPolicy(organization_id=org.id, name=name)
    db.add(policy)
    db.flush()
    version = SlaPolicyVersion(
        policy_id=policy.id,
        version_number=1,
        status="published" if publish else "draft",
        edit_version=1,
        published_at=datetime.now(UTC) if publish else None,
    )
    db.add(version)
    db.flush()
    db.add(
        SlaPolicyRule(
            policy_version_id=version.id,
            rule_key=__import__("uuid").uuid4(),
            priority=10,
            is_enabled=True,
            duration_days=duration,
            conditions={
                "schema_version": 1,
                "conditions": [
                    {"field": "severity", "op": "eq", "value": "high"}
                ],
            },
        )
    )
    db.flush()
    if activate:
        policy.active_version_id = version.id
    db.commit()
    return policy


def _snapshot(version_number, due_at, policy_id):
    return {
        "schema_version": 1,
        "matched": True,
        "version_number": version_number,
        "rule_priority": 10,
        "duration_days": 14,
        "anchor": (due_at - timedelta(days=14)).isoformat(),
        "anchor_source": "first_seen_at",
        "resolution_source": "org_default",
        "due_at": due_at.isoformat(),
        "policy_id": policy_id,
    }


# ── pure sla_state truth table ──────────────────────────────────────────────


def test_sla_state_truth_table_and_precedence():
    now = datetime(2026, 1, 10, 12, 0, tzinfo=UTC)

    # No deadline: the snapshot decides not_evaluated vs no_sla.
    assert (
        sla_state(
            due_date=None,
            sla_evaluated_at=None,
            status="open",
            now=now,
        )
        == "not_evaluated"
    )
    assert (
        sla_state(
            due_date=None,
            sla_evaluated_at=now,
            status="open",
            now=now,
        )
        == "no_sla"
    )

    # A non-actionable finding is inactive even when the stored deadline is
    # in the past (historical, not overdue).
    assert (
        sla_state(
            due_date=now - timedelta(days=3),
            sla_evaluated_at=now,
            status="resolved",
            now=now,
        )
        == "inactive"
    )
    assert (
        sla_state(
            due_date=now - timedelta(days=3),
            sla_evaluated_at=now,
            status="accepted_risk",
            now=now,
        )
        == "inactive"
    )

    # Strict breach: exactly-now is not overdue.
    assert (
        sla_state(
            due_date=now,
            sla_evaluated_at=now,
            status="open",
            now=now,
        )
        == "due_soon"
    )
    assert (
        sla_state(
            due_date=now - timedelta(seconds=1),
            sla_evaluated_at=now,
            status="open",
            now=now,
        )
        == "overdue"
    )

    # 48h boundary classifies as due_soon; just beyond is on_track.
    assert (
        sla_state(
            due_date=now + timedelta(hours=48),
            sla_evaluated_at=now,
            status="in_progress",
            now=now,
        )
        == "due_soon"
    )
    assert (
        sla_state(
            due_date=now + timedelta(hours=48, seconds=1),
            sla_evaluated_at=now,
            status="open",
            now=now,
        )
        == "on_track"
    )


# ── finding list / detail fields and query cost ────────────────────────────


def _statements(db, call):
    statements: list[str] = []

    def listener(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    engine = db.get_bind()
    event.listen(engine, "before_cursor_execute", listener)
    try:
        result = call()
    finally:
        event.remove(engine, "before_cursor_execute", listener)
    return result, statements


def test_finding_list_adds_no_sla_queries_and_detail_adds_one(
    client, db, org_factory, auth_headers
):
    org, user = org_factory("display-org", "displayuser", "display@example.com")
    headers = auth_headers("displayuser")
    asset = _asset(db, org)
    policy = _policy(db, org)
    due = datetime.now(UTC) + timedelta(hours=24)
    finding = _finding(
        db,
        org,
        asset,
        due_date=due,
        sla_evaluated_at=datetime.now(UTC),
        sla_policy_id=policy.id,
        sla_evaluation=_snapshot(1, due, policy.id),
    )

    response, statements = _statements(
        db,
        lambda: client.get("/api/v1/findings", headers=headers),
    )
    assert response.status_code == 200, response.text
    item = response.json()["items"][0]
    assert item["due_date"] is not None
    assert item["sla_evaluated_at"] is not None
    assert item["sla_policy_id"] == policy.id
    assert item["sla_state"] in {"due_soon", "overdue"}
    # No SLA *policy* read is added to the list render.
    assert [s for s in statements if "sla_policies" in s.lower()] == []

    response, statements = _statements(
        db,
        lambda: client.get(f"/api/v1/findings/{finding.id}", headers=headers),
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["sla_state"] in {"due_soon", "overdue"}
    assert body["sla"]["policy_name"] == policy.name
    assert body["sla"]["policy_version_number"] == 1
    assert body["sla"]["rule_priority"] == 10
    assert body["sla"]["duration_days"] == 14
    assert body["sla"]["anchor_source"] == "first_seen_at"
    assert body["sla"]["resolution_source"] == "org_default"
    # Exactly one extra read resolves the policy display name.
    policy_reads = [s for s in statements if "sla_policies" in s.lower()]
    assert len(policy_reads) == 1, policy_reads


def test_finding_new_fields_are_tenant_scoped(
    client, db, org_factory, auth_headers
):
    org_a, _ = org_factory("display-a", "displaya", "displaya@example.com")
    org_b, _ = org_factory("display-b", "displayb", "displayb@example.com")
    auth_headers("displaya")

    asset_b = _asset(db, org_b, "b-asset")
    foreign = _finding(
        db,
        org_b,
        asset_b,
        due_date=datetime.now(UTC) - timedelta(days=1),
        sla_evaluated_at=datetime.now(UTC),
        status="open",
    )

    headers_a = _login(client, "displaya")
    listing = client.get("/api/v1/findings", headers=headers_a)
    assert listing.status_code == 200
    assert all(item["id"] != foreign.id for item in listing.json()["items"])

    detail = client.get(f"/api/v1/findings/{foreign.id}", headers=headers_a)
    assert detail.status_code == 404
    assert detail.json()["error"]["code"] == "finding_not_found"


# ── asset effective policy sources ─────────────────────────────────────────


def test_asset_detail_reports_effective_policy_source(
    client, db, org_factory, auth_headers
):
    org, _ = org_factory("asset-sla", "assetsla", "assetsla@example.com")
    headers = auth_headers("assetsla")

    default_policy = _policy(db, org, name="Default")
    assigned_policy = _policy(db, org, name="Assigned")
    org.default_sla_policy_id = default_policy.id
    db.commit()

    assigned_asset = _asset(db, org, "assigned")
    db.add(
        SlaPolicyAssignment(
            organization_id=org.id,
            asset_id=assigned_asset.id,
            policy_id=assigned_policy.id,
        )
    )
    default_asset = _asset(db, org, "default")
    db.commit()

    assigned = client.get(
        f"/api/v1/assets/{assigned_asset.id}", headers=headers
    )
    assert assigned.status_code == 200, assigned.text
    assert assigned.json()["sla_policy"] == {
        "policy_id": assigned_policy.id,
        "name": "Assigned",
        "version_number": 1,
        "source": "asset_assignment",
    }
    assert (
        assigned.json()["sla_assignment_policy_id"] == assigned_policy.id
    )

    default = client.get(
        f"/api/v1/assets/{default_asset.id}", headers=headers
    )
    assert default.status_code == 200
    assert default.json()["sla_policy"]["source"] == "org_default"
    assert default.json()["sla_policy"]["policy_id"] == default_policy.id
    assert default.json()["sla_assignment_policy_id"] is None

    # A foreign asset is an indistinguishable 404.
    other_org = Organization(name="asset-other")
    db.add(other_org)
    db.commit()
    foreign_asset = _asset(db, other_org, "foreign")
    denied = client.get(f"/api/v1/assets/{foreign_asset.id}", headers=headers)
    assert denied.status_code == 404
    assert denied.json()["error"]["code"] == "asset_not_found"


def test_asset_detail_falls_back_to_constants_without_default(
    client, db, org_factory, auth_headers
):
    org, _ = org_factory("no-default", "nodefault", "nodefault@example.com")
    headers = auth_headers("nodefault")
    asset = _asset(db, org, "plain")

    response = client.get(f"/api/v1/assets/{asset.id}", headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()["sla_policy"] == {
        "policy_id": None,
        "name": None,
        "version_number": None,
        "source": "fallback_constants",
    }
    assert response.json()["sla_assignment_policy_id"] is None


# ── policy summary fields ──────────────────────────────────────────────────


def test_policy_list_exposes_summary_fields(
    client, db, org_factory, auth_headers
):
    org, _ = org_factory("policy-fields", "policyfields", "pf@example.com")
    headers = auth_headers("policyfields")

    default_policy = _policy(db, org, name="Default")
    org.default_sla_policy_id = default_policy.id
    draft_policy = _policy(db, org, name="Draft pending", publish=False, activate=False)
    archived_policy = _policy(db, org, name="Archived")
    archived_policy.archived_at = datetime.now(UTC)
    assigned_asset = _asset(db, org, "assigned")
    db.add(
        SlaPolicyAssignment(
            organization_id=org.id,
            asset_id=assigned_asset.id,
            policy_id=default_policy.id,
        )
    )
    db.commit()

    response = client.get(
        "/api/v1/organizations/sla-policies?include_archived=true",
        headers=headers,
    )
    assert response.status_code == 200, response.text
    by_id = {policy["id"]: policy for policy in response.json()}

    default = by_id[default_policy.id]
    assert default["is_default"] is True
    assert default["archived"] is False
    assert default["active_version_number"] == 1
    assert default["has_draft"] is False
    assert default["assignment_count"] == 1

    draft = by_id[draft_policy.id]
    assert draft["is_default"] is False
    assert draft["has_draft"] is True
    assert draft["active_version_number"] is None

    archived = by_id[archived_policy.id]
    assert archived["archived"] is True


def test_partial_rule_list_deletes_omitted_rules(
    client, db, org_factory, auth_headers
):
    org, _ = org_factory("rule-replace", "rulereplace", "rr@example.com")
    headers = auth_headers("rulereplace")
    _stepup(client, headers)

    created = client.post(
        "/api/v1/organizations/sla-policies",
        json={"name": "Replace"},
        headers=headers,
    )
    assert created.status_code == 201, created.text
    policy_id = created.json()["policy"]["id"]
    draft_id = created.json()["draft"]["id"]
    etag = created.headers["ETag"]

    rules_url = (
        f"/api/v1/organizations/sla-policies/{policy_id}"
        f"/versions/{draft_id}/rules"
    )
    two = {
        "rules": [
            {
                "priority": 10,
                "is_enabled": True,
                "duration_days": 7,
                "conditions": {
                    "schema_version": 1,
                    "conditions": [
                        {"field": "severity", "op": "eq", "value": "high"}
                    ],
                },
            },
            {
                "priority": 20,
                "is_enabled": True,
                "duration_days": 14,
                "conditions": {
                    "schema_version": 1,
                    "conditions": [
                        {"field": "severity", "op": "eq", "value": "low"}
                    ],
                },
            },
        ]
    }
    saved = client.put(rules_url, json=two, headers={**headers, "If-Match": etag})
    assert saved.status_code == 200, saved.text
    rules = saved.json()["rules"]
    assert len(rules) == 2
    kept = rules[0]

    etag = saved.headers["ETag"]
    partial = {
        "rules": [
            {
                "rule_key": kept["rule_key"],
                "priority": kept["priority"],
                "is_enabled": True,
                "duration_days": 7,
                "conditions": kept["conditions"],
            }
        ]
    }
    replaced = client.put(
        rules_url, json=partial, headers={**headers, "If-Match": etag}
    )
    assert replaced.status_code == 200, replaced.text
    assert len(replaced.json()["rules"]) == 1
    assert replaced.json()["rules"][0]["rule_key"] == kept["rule_key"]


# ── stale-run recovery ─────────────────────────────────────────────────────


def _backdate_run(db, run_id, minutes: int) -> None:
    db.execute(
        text(
            "UPDATE sla_recalculation_runs "
            "SET updated_at = now() - make_interval(mins => :minutes) "
            "WHERE id = :run_id"
        ),
        {"minutes": minutes, "run_id": run_id},
    )
    db.commit()
    db.expire_all()


def test_stale_run_is_abandoned_and_replaced(
    client, db, org_factory, auth_headers
):
    org, _ = org_factory("stale-org", "staleuser", "stale@example.com")
    headers = auth_headers("staleuser")
    _stepup(client, headers)

    old = create_run(db, organization_id=org.id, mode="backfill")
    db.commit()
    _backdate_run(db, old.id, 31)

    response = client.post(
        "/api/v1/organizations/sla-recalculations",
        json={"mode": "backfill"},
        headers=headers,
    )
    assert response.status_code == 202, response.text

    db.expire_all()
    refreshed = db.get(type(old), old.id)
    assert refreshed.status == "failed"
    assert refreshed.error_detail == "abandoned"
    actions = {
        row.action
        for row in db.query(AuditLog)
        .filter(AuditLog.organization_id == org.id)
        .all()
    }
    assert "sla_policy.recalculation_abandoned" in actions


def test_recent_active_run_still_conflicts(
    client, db, org_factory, auth_headers
):
    org, _ = org_factory("fresh-org", "freshuser", "fresh@example.com")
    headers = auth_headers("freshuser")
    _stepup(client, headers)

    run = create_run(db, organization_id=org.id, mode="backfill")
    db.commit()
    _backdate_run(db, run.id, 5)

    response = client.post(
        "/api/v1/organizations/sla-recalculations",
        json={"mode": "backfill"},
        headers=headers,
    )
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "sla_recalc_in_progress"
    db.expire_all()
    assert db.get(type(run), run.id).status == "pending"


# ── frontend constants drift guard ─────────────────────────────────────────


def test_frontend_sla_constants_match_backend():
    """frontend/src/lib/sla.ts must mirror the backend constant sets."""
    import re

    from services.findings.sla_config import SLA_CATEGORIES, SLA_SEVERITIES

    source = (REPO_ROOT / "frontend" / "src" / "lib" / "sla.ts").read_text(
        encoding="utf-8"
    )

    def _array(name: str) -> set[str]:
        match = re.search(
            rf"export const {name}\s*=\s*\[(.*?)\]\s*(?:as const)?",
            source,
            re.DOTALL,
        )
        assert match, (
            f"Could not find `export const {name} = [...]` in "
            "frontend/src/lib/sla.ts"
        )
        return set(re.findall(r"'([^']+)'", match.group(1)))

    assert _array("SLA_SEVERITIES") == set(SLA_SEVERITIES), (
        "SLA severities drifted between frontend/src/lib/sla.ts and "
        "backend/services/findings/sla_config.py -- update both files"
    )
    assert _array("SLA_CATEGORIES") == set(SLA_CATEGORIES), (
        "SLA categories drifted between frontend/src/lib/sla.ts and "
        "backend/services/findings/sla_config.py -- update both files"
    )
