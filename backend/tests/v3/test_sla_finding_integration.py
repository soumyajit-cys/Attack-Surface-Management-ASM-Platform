"""Phase 4b.5 Slice 5: SLA evaluation inside the finding lifecycle.

Covers insert-time evaluation, rescan preservation, reopen without/with a
matching rule, severity escalation/downgrade semantics, every wired mutation
path (upsert, single PATCH, bulk status, discovery, CVE enrichment), bundle
pinning per job/request, tenant refusal, and the status/severity guard test.

Slice 5 only: no recalculation/backfill, breach sweep or API-surface changes
are exercised here.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest

from models import (
    Asset,
    SlaPolicy,
    SlaPolicyAssignment,
    SlaPolicyRule,
    SlaPolicyVersion,
)
from services.findings.sla import (
    SLA_CHANGE_EVENT_TYPE,
    apply_reopen,
    apply_severity_change,
    evaluate_finding,
    fallback_bundle,
    resolve_for_asset,
    severity_rank,
)

UTC = timezone.utc
BACKEND_ROOT = Path(__file__).resolve().parents[2]


# ── helpers ─────────────────────────────────────────────────────────────────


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
    severity: str | None = "critical",
    enabled: bool = True,
) -> SlaPolicyRule:
    rule = SlaPolicyRule(
        policy_version_id=version.id,
        rule_key=uuid4(),
        priority=priority,
        is_enabled=enabled,
        duration_days=duration,
        conditions=(
            {"schema_version": 1, "conditions": []}
            if severity is None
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
    rules: tuple[dict, ...] = (),
    publish: bool = True,
) -> SlaPolicyVersion:
    now = datetime.now(UTC)
    version = SlaPolicyVersion(
        policy_id=policy.id,
        version_number=version_number,
        status="published" if publish else "draft",
        edit_version=1,
        published_at=now if publish else None,
    )
    db.add(version)
    db.flush()
    for spec in rules:
        _add_rule(db, version, **spec)
    return version


def _make_policy(
    db, organization_id: int, name: str, *, rules: tuple[dict, ...] = ()
) -> tuple[SlaPolicy, SlaPolicyVersion]:
    policy = SlaPolicy(organization_id=organization_id, name=name)
    db.add(policy)
    db.flush()
    version = _add_version(db, policy, rules=rules)
    policy.active_version_id = version.id
    db.commit()
    return policy, version


def _make_default_policy(db, org, *, rules: tuple[dict, ...]):
    policy, version = _make_policy(db, org.id, "Default SLA", rules=rules)
    org.default_sla_policy_id = policy.id
    db.commit()
    return policy, version


def _make_asset(db, organization_id: int, name: str = "asset") -> Asset:
    asset = Asset(organization_id=organization_id, name=name)
    db.add(asset)
    db.commit()
    return asset


def _assign(db, organization_id, asset_id, policy_id) -> None:
    db.add(
        SlaPolicyAssignment(
            organization_id=organization_id,
            asset_id=asset_id,
            policy_id=policy_id,
        )
    )
    db.commit()


def _make_user(db, organization_id: int, username: str, role: str = "admin"):
    from auth.security import hash_password
    from models.user import User

    user = User(
        organization_id=organization_id,
        username=username,
        email=f"{username}@example.com",
        password_hash=hash_password("password123"),
        role=role,
    )
    db.add(user)
    db.commit()
    return user


def _headers(user) -> dict[str, str]:
    from auth.jwt import create_access_token

    return {"Authorization": f"Bearer {create_access_token(user.id)}"}


def _seed_finding(db, organization_id, asset_id, *, key="seed", **kwargs):
    from models.finding import Finding

    defaults = dict(
        organization_id=organization_id,
        asset_id=asset_id,
        title=f"Finding {key}",
        severity="high",
        category="test",
        dedupe_key=f"test:{key}",
        status="open",
        version=1,
    )
    defaults.update(kwargs)
    finding = Finding(**defaults)
    db.add(finding)
    db.commit()
    return finding


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _assert_near(actual: datetime, expected: datetime, seconds: int = 10) -> None:
    assert abs((_utc(actual) - _utc(expected)).total_seconds()) <= seconds, (
        actual,
        expected,
    )


def _sla_events(db, finding_id: int, event_type: str = SLA_CHANGE_EVENT_TYPE):
    from models.finding_event import FindingEvent

    return (
        db.query(FindingEvent)
        .filter(
            FindingEvent.finding_id == finding_id,
            FindingEvent.event_type == event_type,
        )
        .all()
    )


@pytest.fixture()
def org(db, org_factory):
    organization, _ = org_factory("sla-slice5-org", "slice5user", "slice5@example.com")
    return organization


@pytest.fixture()
def api_env(db, org):
    user = _make_user(db, org.id, "slice5admin")
    return {"org": org, "user": user, "headers": _headers(user)}


# ── insert-time evaluation ──────────────────────────────────────────────────


def test_insert_sets_due_date_and_snapshot(db, org):
    from services.findings.upsert import upsert_finding

    policy, version = _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 14, "severity": "high"},)
    )
    asset = _make_asset(db, org.id)
    anchor = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)

    finding, created = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key="insert:high",
        title="High finding",
        severity="high",
        category="test",
        first_seen_at=anchor,
    )

    assert created is True
    assert finding.due_date is not None
    _assert_near(finding.due_date, anchor + timedelta(days=14))
    assert finding.sla_policy_id == policy.id
    assert finding.sla_policy_version_id == version.id
    assert finding.sla_rule_id is not None
    assert finding.sla_rule_key is not None
    assert finding.sla_evaluated_at is not None
    snapshot = finding.sla_evaluation
    assert snapshot["matched"] is True
    assert snapshot["anchor_source"] == "first_seen_at"
    assert snapshot["duration_days"] == 14
    assert snapshot["policy_id"] == policy.id


def test_insert_unmatched_still_records_snapshot(db, org):
    from services.findings.upsert import upsert_finding

    policy, version = _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 7, "severity": "critical"},)
    )
    asset = _make_asset(db, org.id)
    anchor = datetime(2026, 1, 1, tzinfo=UTC)

    finding, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key="insert:low",
        title="Low finding",
        severity="low",
        first_seen_at=anchor,
    )

    assert finding.due_date is None
    assert finding.sla_rule_id is None
    assert finding.sla_rule_key is None
    assert finding.sla_evaluated_at is not None
    assert finding.sla_evaluation["matched"] is False
    assert finding.sla_policy_id == policy.id
    assert finding.sla_policy_version_id == version.id


def test_insert_info_fallback_has_null_policy_and_due(db, org):
    from services.findings.upsert import upsert_finding

    asset = _make_asset(db, org.id)

    finding, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key="insert:info",
        title="Info finding",
        severity="info",
    )

    assert finding.due_date is None
    assert finding.sla_policy_id is None
    assert finding.sla_policy_version_id is None
    assert finding.sla_rule_id is None
    assert finding.sla_evaluated_at is not None
    assert finding.sla_evaluation["matched"] is False
    assert finding.sla_evaluation["resolution_source"] == "fallback_constants"


def test_insert_anchor_falls_back_to_now_and_shares_one_clock(db, org):
    from services.findings.upsert import upsert_finding

    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 14, "severity": "high"},)
    )
    asset = _make_asset(db, org.id)

    finding, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key="insert:now",
        title="No first seen",
        severity="high",
    )

    snapshot = finding.sla_evaluation
    assert snapshot["anchor_source"] == "evaluated_at"
    # Anchor and evaluated_at come from a single ``now``.
    assert snapshot["anchor"] == snapshot["evaluated_at"]
    anchor = datetime.fromisoformat(snapshot["anchor"])
    _assert_near(finding.due_date, anchor + timedelta(days=14))


# ── rescan preservation ─────────────────────────────────────────────────────


def test_rescan_preserves_sla_columns(db, org):
    from services.findings.upsert import upsert_finding

    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 14, "severity": "high"},)
    )
    asset = _make_asset(db, org.id)

    first, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key="rescan:same",
        title="Same",
        severity="high",
        first_seen_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    due = first.due_date
    evaluated_at = first.sla_evaluated_at
    snapshot = dict(first.sla_evaluation)
    db.commit()

    again, created = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key="rescan:same",
        title="Same",
        severity="high",
        last_seen_scan_id=None,
    )

    assert created is False
    assert again.due_date == due
    assert again.sla_evaluated_at == evaluated_at
    assert again.sla_evaluation == snapshot
    assert _sla_events(db, again.id) == []


def test_legacy_null_evaluation_stays_null_on_rescan(db, org):
    from services.findings.upsert import upsert_finding

    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 14, "severity": "high"},)
    )
    asset = _make_asset(db, org.id)
    legacy = _seed_finding(
        db,
        org.id,
        asset.id,
        key="legacy",
        severity="high",
        due_date=None,
        sla_evaluated_at=None,
        sla_evaluation=None,
    )

    updated, created = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key=legacy.dedupe_key,
        title="Legacy",
        severity="high",
    )

    assert created is False
    assert updated.due_date is None
    assert updated.sla_evaluated_at is None
    assert updated.sla_evaluation is None
    assert updated.sla_policy_id is None


def test_rescan_without_severity_leaves_sla_untouched(db, org):
    from services.findings.upsert import upsert_finding

    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 14, "severity": "high"},)
    )
    policy = (
        db.query(SlaPolicy)
        .filter(SlaPolicy.organization_id == org.id, SlaPolicy.archived_at.is_(None))
        .one()
    )
    version = db.get(SlaPolicyVersion, policy.active_version_id)
    asset = _make_asset(db, org.id)
    seeded = _seed_finding(
        db,
        org.id,
        asset.id,
        key="nosev",
        severity="high",
        due_date=datetime(2026, 5, 1, tzinfo=UTC),
        sla_evaluated_at=datetime(2026, 1, 1, tzinfo=UTC),
        sla_evaluation={"matched": True, "sentinel": True},
        sla_policy_id=policy.id,
        sla_policy_version_id=version.id,
    )

    updated, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key=seeded.dedupe_key,
        title="No severity on rescan",
    )

    assert updated.due_date == datetime(2026, 5, 1, tzinfo=UTC)
    assert updated.sla_evaluated_at == datetime(2026, 1, 1, tzinfo=UTC)
    assert updated.sla_evaluation == {"matched": True, "sentinel": True}
    assert updated.sla_policy_id == policy.id


# ── reopen through the single PATCH ─────────────────────────────────────────


def test_patch_reopen_restarts_clock_and_clears_alert(db, api_env, client):
    org = api_env["org"]
    headers = api_env["headers"]
    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 14, "severity": "high"},)
    )
    asset = _make_asset(db, org.id)
    old_due = datetime(2026, 1, 5, tzinfo=UTC)
    finding = _seed_finding(
        db,
        org.id,
        asset.id,
        key="patch-reopen",
        status="resolved",
        severity="high",
        due_date=old_due,
        sla_alerted_at=datetime(2026, 1, 4, tzinfo=UTC),
    )

    response = client.patch(
        f"/api/v1/findings/{finding.id}",
        json={"status": "open"},
        headers={**headers, "If-Match": f'"{finding.version}"'},
    )
    assert response.status_code == 200, response.text

    db.expire_all()
    refreshed = db.get(type(finding), finding.id)
    assert refreshed.status == "open"
    assert refreshed.sla_alerted_at is None
    assert refreshed.due_date is not None
    assert refreshed.due_date > old_due
    _assert_near(refreshed.due_date, datetime.now(UTC) + timedelta(days=14))
    events = _sla_events(db, finding.id)
    assert len(events) == 1
    payload = json.loads(events[0].comment)
    assert payload["reason"] == "reopen"


def test_patch_reopen_false_positive_to_open(db, api_env, client):
    org = api_env["org"]
    headers = api_env["headers"]
    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 30, "severity": "medium"},)
    )
    asset = _make_asset(db, org.id)
    finding = _seed_finding(
        db,
        org.id,
        asset.id,
        key="fp-reopen",
        status="false_positive",
        severity="medium",
        due_date=None,
    )

    response = client.patch(
        f"/api/v1/findings/{finding.id}",
        json={"status": "open"},
        headers={**headers, "If-Match": f'"{finding.version}"'},
    )
    assert response.status_code == 200, response.text

    db.expire_all()
    refreshed = db.get(type(finding), finding.id)
    assert refreshed.due_date is not None
    _assert_near(refreshed.due_date, datetime.now(UTC) + timedelta(days=30))
    assert len(_sla_events(db, finding.id)) == 1


def test_patch_reopen_without_matching_rule_clears_due(db, api_env, client):
    org = api_env["org"]
    headers = api_env["headers"]
    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 7, "severity": "critical"},)
    )
    asset = _make_asset(db, org.id)
    finding = _seed_finding(
        db,
        org.id,
        asset.id,
        key="reopen-unmatched",
        status="resolved",
        severity="low",
        due_date=datetime(2026, 1, 10, tzinfo=UTC),
    )

    response = client.patch(
        f"/api/v1/findings/{finding.id}",
        json={"status": "open"},
        headers={**headers, "If-Match": f'"{finding.version}"'},
    )
    assert response.status_code == 200, response.text

    db.expire_all()
    refreshed = db.get(type(finding), finding.id)
    assert refreshed.due_date is None
    assert refreshed.sla_evaluation["matched"] is False
    assert len(_sla_events(db, finding.id)) == 1


def test_accepted_risk_to_open_is_not_a_reopen(db, api_env, client):
    org = api_env["org"]
    headers = api_env["headers"]
    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 14, "severity": "high"},)
    )
    asset = _make_asset(db, org.id)
    old_due = datetime(2026, 2, 1, tzinfo=UTC)
    finding = _seed_finding(
        db,
        org.id,
        asset.id,
        key="accepted",
        status="accepted_risk",
        severity="high",
        due_date=old_due,
        sla_alerted_at=datetime(2026, 1, 20, tzinfo=UTC),
    )

    response = client.patch(
        f"/api/v1/findings/{finding.id}",
        json={"status": "open"},
        headers={**headers, "If-Match": f'"{finding.version}"'},
    )
    assert response.status_code == 200, response.text

    db.expire_all()
    refreshed = db.get(type(finding), finding.id)
    assert refreshed.due_date == old_due
    assert refreshed.sla_alerted_at == datetime(2026, 1, 20, tzinfo=UTC)
    assert _sla_events(db, finding.id) == []


# ── bulk reopen ─────────────────────────────────────────────────────────────


def test_bulk_reopen_restarts_clock_and_emits_event(db, api_env, client):
    org = api_env["org"]
    headers = api_env["headers"]
    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 14, "severity": "high"},)
    )
    asset = _make_asset(db, org.id)
    resolved = _seed_finding(
        db, org.id, asset.id, key="bulk-res", status="resolved", severity="high",
        sla_alerted_at=datetime(2026, 1, 1, tzinfo=UTC),
    )

    response = client.post(
        "/api/v1/findings/bulk/status",
        json={
            "items": [{"id": resolved.id, "version": resolved.version}],
            "status": "open",
        },
        headers=headers,
    )
    assert response.status_code == 200, response.text

    db.expire_all()
    refreshed = db.get(type(resolved), resolved.id)
    assert refreshed.status == "open"
    assert refreshed.sla_alerted_at is None
    _assert_near(refreshed.due_date, datetime.now(UTC) + timedelta(days=14))
    assert len(_sla_events(db, resolved.id)) == 1


def test_bulk_reopen_pins_bundle_once_per_request(
    db, api_env, client, monkeypatch
):
    org = api_env["org"]
    headers = api_env["headers"]
    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 14, "severity": "high"},)
    )
    asset = _make_asset(db, org.id)
    findings = [
        _seed_finding(
            db, org.id, asset.id, key=f"pin-{i}", status="resolved", severity="high"
        )
        for i in range(5)
    ]

    calls: list[list[int]] = []
    import services.findings.bulk as bulk_module

    real = bulk_module.resolve_for_assets

    def spy(database, organization_id, asset_ids=None):
        calls.append(list(asset_ids or []))
        return real(database, organization_id, asset_ids=asset_ids)

    monkeypatch.setattr(bulk_module, "resolve_for_assets", spy)

    response = client.post(
        "/api/v1/findings/bulk/status",
        json={
            "items": [{"id": f.id, "version": f.version} for f in findings],
            "status": "open",
        },
        headers=headers,
    )
    assert response.status_code == 200, response.text
    assert len(calls) == 1


def test_bulk_non_reopen_status_does_not_resolve_bundle(
    db, api_env, client, monkeypatch
):
    org = api_env["org"]
    headers = api_env["headers"]
    asset = _make_asset(db, org.id)
    open_finding = _seed_finding(
        db, org.id, asset.id, key="bulk-inprog", status="open", severity="high"
    )

    calls: list[list[int]] = []
    import services.findings.bulk as bulk_module

    def spy(database, organization_id, asset_ids=None):
        calls.append(list(asset_ids or []))
        raise AssertionError("bundle must not resolve without a reopen")

    monkeypatch.setattr(bulk_module, "resolve_for_assets", spy)

    response = client.post(
        "/api/v1/findings/bulk/status",
        json={
            "items": [{"id": open_finding.id, "version": open_finding.version}],
            "status": "in_progress",
        },
        headers=headers,
    )
    assert response.status_code == 200, response.text
    assert calls == []


# ── severity escalation / downgrade via upsert ──────────────────────────────


def test_severity_escalation_uses_min_due_and_records_event(db, org):
    from services.findings.upsert import upsert_finding

    _make_default_policy(
        db,
        org,
        rules=(
            {"priority": 10, "duration": 7, "severity": "critical"},
            {"priority": 40, "duration": 90, "severity": "low"},
        ),
    )
    asset = _make_asset(db, org.id)
    anchor = datetime.now(UTC)
    finding, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key="esc:one",
        title="Escalating",
        severity="low",
        first_seen_at=anchor,
    )
    low_due = finding.due_date
    _assert_near(low_due, anchor + timedelta(days=90))
    db.commit()

    escalated, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key="esc:one",
        title="Escalating",
        severity="critical",
    )

    assert escalated.due_date is not None
    # Now + 7 days is earlier than the original low deadline.
    _assert_near(escalated.due_date, datetime.now(UTC) + timedelta(days=7))
    assert _utc(escalated.due_date) < _utc(low_due)
    events = _sla_events(db, escalated.id)
    assert len(events) == 1
    payload = json.loads(events[0].comment)
    assert payload["reason"] == "severity_escalation"
    assert payload["new_due_date"] is not None


def test_severity_escalation_never_extends_existing_due(db, org):
    from services.findings.upsert import upsert_finding

    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 7, "severity": "critical"},)
    )
    asset = _make_asset(db, org.id)
    soon = datetime.now(UTC) + timedelta(days=1)
    seeded = _seed_finding(
        db,
        org.id,
        asset.id,
        key="esc-short",
        severity="high",
        due_date=soon,
        sla_evaluated_at=datetime(2026, 1, 1, tzinfo=UTC),
        sla_evaluation={"matched": True, "sentinel": True},
    )

    updated, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key=seeded.dedupe_key,
        title="Soon",
        severity="critical",
    )

    # change_time + 7d is later than the existing deadline: min keeps it.
    _assert_near(updated.due_date, soon)
    assert updated.sla_evaluation == {"matched": True, "sentinel": True}
    assert _sla_events(db, updated.id) == []


def test_severity_downgrade_keeps_due_and_snapshot(db, org):
    from services.findings.upsert import upsert_finding

    _make_default_policy(
        db,
        org,
        rules=(
            {"priority": 10, "duration": 7, "severity": "critical"},
            {"priority": 40, "duration": 90, "severity": "low"},
        ),
    )
    asset = _make_asset(db, org.id)
    finding, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key="down:one",
        title="Downgrade",
        severity="critical",
        first_seen_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    due = finding.due_date
    snapshot = dict(finding.sla_evaluation)
    db.commit()

    updated, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key="down:one",
        title="Downgrade",
        severity="low",
    )

    assert updated.due_date == due
    assert updated.sla_evaluation == snapshot
    assert _sla_events(db, updated.id) == []


def test_severity_escalation_without_matching_rule_keeps_due(db, org):
    from services.findings.upsert import upsert_finding

    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 7, "severity": "critical"},)
    )
    asset = _make_asset(db, org.id)
    seeded = _seed_finding(
        db,
        org.id,
        asset.id,
        key="esc-norule",
        severity="low",
        due_date=None,
        sla_evaluated_at=datetime(2026, 1, 1, tzinfo=UTC),
        sla_evaluation={"matched": False},
    )

    updated, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key=seeded.dedupe_key,
        title="No rule",
        severity="high",
    )

    assert updated.due_date is None
    assert updated.sla_evaluation == {"matched": False}
    assert _sla_events(db, updated.id) == []


def test_severity_escalation_fills_null_due_for_legacy(db, org):
    from services.findings.upsert import upsert_finding

    _make_default_policy(
        db, org, rules=({"priority": 20, "duration": 14, "severity": "high"},)
    )
    asset = _make_asset(db, org.id)
    legacy = _seed_finding(
        db,
        org.id,
        asset.id,
        key="fill",
        severity="low",
        due_date=None,
        sla_evaluated_at=None,
    )

    updated, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key=legacy.dedupe_key,
        title="Fill",
        severity="high",
    )

    assert updated.due_date is not None
    _assert_near(updated.due_date, datetime.now(UTC) + timedelta(days=14))
    assert updated.sla_evaluated_at is not None
    assert updated.sla_evaluation["matched"] is True
    assert len(_sla_events(db, updated.id)) == 1


def test_severity_change_never_writes_alerted_at(db, org):
    from services.findings.upsert import upsert_finding

    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 7, "severity": "critical"},)
    )
    asset = _make_asset(db, org.id)
    alerted = datetime(2026, 3, 1, tzinfo=UTC)
    seeded = _seed_finding(
        db,
        org.id,
        asset.id,
        key="alerted",
        severity="low",
        due_date=datetime.now(UTC) + timedelta(days=400),
        sla_alerted_at=alerted,
        sla_evaluated_at=datetime(2026, 1, 1, tzinfo=UTC),
        sla_evaluation={"matched": True},
    )

    updated, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key=seeded.dedupe_key,
        title="Alerted",
        severity="critical",
    )

    # A real escalation happened, and it still must not stamp the alert time.
    assert updated.due_date is not None
    _assert_near(updated.due_date, datetime.now(UTC) + timedelta(days=7))
    assert updated.sla_alerted_at == alerted


# ── archived policy / bundle tenant handling ────────────────────────────────


def test_archived_policy_preserves_due_on_rescan(db, org):
    from services.findings.upsert import upsert_finding

    policy, _ = _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 14, "severity": "high"},)
    )
    asset = _make_asset(db, org.id)
    finding, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key="arch:one",
        title="Archived",
        severity="high",
        first_seen_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    due = finding.due_date
    snapshot = dict(finding.sla_evaluation)
    db.commit()

    policy.archived_at = datetime.now(UTC)
    db.commit()

    # Same severity: conflict path never re-evaluates, so the deadline holds.
    updated, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key="arch:one",
        title="Archived",
        severity="high",
    )
    assert updated.due_date == due
    assert updated.sla_evaluation == snapshot


def test_apply_helpers_refuse_foreign_bundle():
    from services.findings.sla import PinnedPolicy, SlaBundle

    foreign = SlaBundle(
        resolution_source="asset_assignment",
        policy=PinnedPolicy(
            id=99, organization_id=2, name="other", active_version_id=None
        ),
        version=None,
        rules=(),
    )
    with pytest.raises(ValueError):
        apply_reopen(
            foreign,
            organization_id=1,
            severity="high",
            category="test",
            reopened_at=datetime.now(UTC),
            existing_due_at=None,
            existing_policy_id=None,
            existing_policy_version_id=None,
        )
    with pytest.raises(ValueError):
        apply_severity_change(
            foreign,
            organization_id=1,
            old_severity="low",
            new_severity="critical",
            category="test",
            changed_at=datetime.now(UTC),
            existing_due_at=None,
            existing_policy_id=None,
            existing_policy_version_id=None,
        )


def test_asset_assignment_bundle_is_used_for_insert(db, org):
    from services.findings.upsert import upsert_finding

    default_policy, _ = _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 30, "severity": "high"},)
    )
    assigned_policy, _ = _make_policy(
        db,
        org.id,
        "Assigned",
        rules=({"priority": 10, "duration": 3, "severity": "high"},),
    )
    asset = _make_asset(db, org.id)
    _assign(db, org.id, asset.id, assigned_policy.id)
    anchor = datetime(2026, 1, 1, tzinfo=UTC)

    finding, _ = upsert_finding(
        db,
        org_id=org.id,
        asset_id=asset.id,
        dedupe_key="assign:one",
        title="Assigned",
        severity="high",
        first_seen_at=anchor,
    )

    assert finding.sla_policy_id == assigned_policy.id
    _assert_near(finding.due_date, anchor + timedelta(days=3))
    assert finding.sla_policy_id != default_policy.id


# ── discovery / CVE parity ──────────────────────────────────────────────────


def test_discovery_persist_evaluates_insert_sla(db, org):
    from models.scan_history import ScanHistory
    from tasks.discovery_tasks import _generate_and_persist_findings

    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 5, "severity": None},)
    )
    asset = _make_asset(db, org.id, "disc-asset")
    scan = ScanHistory(
        organization_id=org.id,
        asset_id=asset.id,
        target=asset.name,
        status="running",
        scope="full",
    )
    db.add(scan)
    db.commit()

    created = _generate_and_persist_findings(
        db, scan, asset.id, {"open_port_numbers": [443]}
    )
    db.commit()

    assert len(created) == 1
    finding = created[0]
    assert finding.due_date is not None
    assert finding.sla_evaluated_at is not None
    assert finding.sla_evaluation["matched"] is True


def _seed_asset_with_banner(db, org_id, asset_name, banner, port=80):
    from models.domain import Domain
    from models.port import Port
    from models.subdomain import Subdomain

    asset = Asset(organization_id=org_id, name=asset_name)
    db.add(asset)
    db.flush()
    domain = Domain(organization_id=org_id, asset_id=asset.id, domain=asset_name)
    db.add(domain)
    db.flush()
    sub = Subdomain(domain_id=domain.id, subdomain=f"www.{asset_name}", source="primary")
    db.add(sub)
    db.flush()
    db.add(
        Port(
            subdomain_id=sub.id,
            port=port,
            protocol="tcp",
            service="http",
            status="open",
            banner=banner,
        )
    )
    db.commit()
    return asset


def test_cve_enrichment_evaluates_insert_sla(db, org, monkeypatch):
    from models.finding import Finding
    from tasks.cve_tasks import enrich_asset_findings

    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 7, "severity": "critical"},)
    )
    asset = _seed_asset_with_banner(
        db, org.id, "cve-sla.example.com", "Server: nginx/1.18.0"
    )
    monkeypatch.setattr(
        "tasks.cve_tasks.enrich_service_banner",
        lambda service, banner: [
            {
                "cve_id": "CVE-2026-0001",
                "cvss": 9.8,
                "severity": "critical",
                "summary": "test",
                "product": "nginx",
                "version": "1.18.0",
            }
        ],
    )

    result = enrich_asset_findings.apply(args=[asset.id]).get()
    assert result["created"] == 1

    db.expire_all()
    finding = (
        db.query(Finding)
        .filter(Finding.organization_id == org.id, Finding.asset_id == asset.id)
        .one()
    )
    assert finding.due_date is not None
    assert finding.sla_evaluated_at is not None
    assert finding.sla_evaluation["matched"] is True
    _assert_near(finding.due_date, datetime.now(UTC) + timedelta(days=7))


# ── helper-level unit checks ────────────────────────────────────────────────


def test_severity_rank_reuses_shared_ordering():
    assert severity_rank("critical") > severity_rank("high")
    assert severity_rank("high") > severity_rank("medium")
    assert severity_rank("info") == 1
    assert severity_rank("not-a-severity") is None
    assert severity_rank(None) is None


def test_apply_reopen_uses_reopen_anchor_and_clears_alert():
    bundle = fallback_bundle()
    when = datetime(2026, 4, 1, tzinfo=UTC)
    change = apply_reopen(
        bundle,
        organization_id=1,
        severity="high",
        category="test",
        reopened_at=when,
        existing_due_at=datetime(2026, 1, 1, tzinfo=UTC),
        existing_policy_id=None,
        existing_policy_version_id=None,
    )
    assert change.reason == "reopen"
    assert change.patch["sla_alerted_at"] is None
    _assert_near(change.patch["due_date"], when + timedelta(days=14))
    assert change.patch["sla_evaluation"]["anchor_source"] == "reopen"


def test_evaluate_finding_matches_upsert_snapshot_shape(db, org):
    _make_default_policy(
        db, org, rules=({"priority": 10, "duration": 14, "severity": "high"},)
    )
    bundle = resolve_for_asset(db, org.id, _make_asset(db, org.id).id)
    anchor = datetime(2026, 2, 1, tzinfo=UTC)
    evaluation = evaluate_finding(
        bundle,
        {"severity": "high", "category": "test"},
        first_seen_at=anchor,
        created_at=None,
        evaluated_at=anchor,
    )
    snapshot = evaluation.to_snapshot()
    assert snapshot["anchor_source"] == "first_seen_at"
    assert snapshot["matched"] is True
    assert snapshot["due_at"] is not None


# ── guard: every status/severity mutation site is wired ─────────────────────

_WIRED_FILES = {
    "app/api/v1/findings.py",
    "services/findings/bulk.py",
    "services/findings/upsert.py",
}

_FINDING_ASSIGNMENT = re.compile(
    r"\b(?:finding|f)\.(?:status|severity)\s*=\s*[^=]"
)


def test_all_finding_status_severity_assignments_are_wired():
    """No status/severity assignment may bypass the SLA-aware wired paths.

    The allowlist is intentionally narrow: new writers must either route
    through ``upsert_finding`` (severity) or the PATCH/bulk services (status),
    or be added here after wiring reopen/escalation.
    """
    offenders: list[str] = []
    hits: set[str] = set()
    for root in ("app", "services", "tasks"):
        for path in sorted((BACKEND_ROOT / root).rglob("*.py")):
            relative = str(path.relative_to(BACKEND_ROOT))
            text = path.read_text(encoding="utf-8")
            for match in _FINDING_ASSIGNMENT.finditer(text):
                hits.add(relative)
                if relative not in _WIRED_FILES:
                    line = text.count("\n", 0, match.start()) + 1
                    offenders.append(f"{relative}:{line}: {match.group(0).strip()}")

    assert not offenders, "Unwired finding status/severity assignments:\n" + "\n".join(
        offenders
    )
    # Prove the scanner is not vacuous.
    assert "app/api/v1/findings.py" in hits
    assert "services/findings/bulk.py" in hits


# ── guard: sla_alerted_at writes stay in the SLA service + reopen path ──────

_ALERTED_WRITERS = {
    # Slice 6 recalculation/backfill is the only new writer.
    "services/findings/sla_recalc.py",
}

_ALERTED_ASSIGNMENT = re.compile(
    r"\b(?:finding|f)\.sla_alerted_at\s*=\s*[^=]"
)


def test_sla_alerted_at_writes_are_confined():
    """No module may set ``sla_alerted_at`` outside the reviewed writers.

    Slice 5's reopen path applies the ``SlaClockChange.patch`` mapping via
    ``setattr``, so it never appears as a direct assignment. The recalculation
    service owns the baseline/clear semantics for the job.
    """
    offenders: list[str] = []
    hits: set[str] = set()
    for root in ("app", "services", "tasks"):
        for path in sorted((BACKEND_ROOT / root).rglob("*.py")):
            relative = str(path.relative_to(BACKEND_ROOT))
            text = path.read_text(encoding="utf-8")
            for match in _ALERTED_ASSIGNMENT.finditer(text):
                hits.add(relative)
                if relative not in _ALERTED_WRITERS:
                    line = text.count("\n", 0, match.start()) + 1
                    offenders.append(
                        f"{relative}:{line}: {match.group(0).strip()}"
                    )

    assert not offenders, (
        "Unwired sla_alerted_at assignments:\n" + "\n".join(offenders)
    )
    assert "services/findings/sla_recalc.py" in hits
