"""Phase 4b.5 Slice 6: shared SLA recalculation/backfill service.

Covers backfill resolution levels, anchor fallback, baselining, recalculate
semantics (policy change, reopened clock, drift, idempotency), dry-run parity,
bundle pinning, resumability/redelivery, tenant scope, bounded batch queries,
event rules and two-session concurrency.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import event, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

import services.findings.sla_recalc as recalc
from models import (
    Asset,
    Finding,
    FindingEvent,
    Organization,
    SlaPolicy,
    SlaPolicyAssignment,
    SlaPolicyRule,
    SlaPolicyVersion,
    SlaRecalculationRun,
)
from services.findings.sla import (
    SLA_CHANGE_EVENT_TYPE,
    apply_reopen,
    apply_severity_change,
    resolve_for_asset,
    resolve_for_assets,
    resolve_for_org,
)
from services.findings.sla_recalc import (
    ABANDONED,
    MODE_BACKFILL,
    MODE_RECALCULATE,
    create_run,
    execute_run,
)
from tasks.sla_tasks import recalculate_sla_deadlines

UTC = timezone.utc


# ── helpers ─────────────────────────────────────────────────────────────────


def _conditions(*severities: str) -> dict:
    return {
        "schema_version": 1,
        "conditions": [
            {"field": "severity", "op": "in", "value": list(severities)}
        ],
    }


def _make_policy(db, org, rules, *, name="Policy", default=False):
    """Create a published policy version and optionally make it the default."""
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
    for index, (severity, duration) in enumerate(rules):
        db.add(
            SlaPolicyRule(
                policy_version_id=version.id,
                rule_key=uuid.uuid4(),
                priority=(index + 1) * 10,
                is_enabled=True,
                duration_days=duration,
                conditions=_conditions(severity),
            )
        )
    db.flush()
    policy.active_version_id = version.id
    if default:
        org.default_sla_policy_id = policy.id
    db.commit()
    return policy, version


def _add_version(db, policy, rules, *, version_number=2):
    version = SlaPolicyVersion(
        policy_id=policy.id,
        version_number=version_number,
        status="published",
        edit_version=1,
        published_at=datetime.now(UTC),
    )
    db.add(version)
    db.flush()
    for index, (severity, duration) in enumerate(rules):
        db.add(
            SlaPolicyRule(
                policy_version_id=version.id,
                rule_key=uuid.uuid4(),
                priority=(index + 1) * 10,
                is_enabled=True,
                duration_days=duration,
                conditions=_conditions(severity),
            )
        )
    db.flush()
    policy.active_version_id = version.id
    db.commit()
    return version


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
    severity="high",
    status="open",
    first_seen_at=None,
    created_at=None,
    **kwargs,
) -> Finding:
    finding = Finding(
        organization_id=org.id,
        asset_id=asset.id,
        title=kwargs.pop("title", f"finding-{uuid.uuid4().hex[:8]}"),
        severity=severity,
        category=kwargs.pop("category", "test"),
        dedupe_key=kwargs.pop("dedupe_key", f"k-{uuid.uuid4().hex}"),
        status=status,
        version=1,
        first_seen_at=first_seen_at,
        created_at=created_at,
        **kwargs,
    )
    db.add(finding)
    db.commit()
    return finding


def _run(db, org, mode, **kwargs):
    run = create_run(
        db, organization_id=org.id, mode=mode, **kwargs
    )
    db.commit()
    return execute_run(db, run.id)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _assert_near(actual: datetime, expected: datetime, seconds: int = 10) -> None:
    assert abs((_utc(actual) - _utc(expected)).total_seconds()) <= seconds, (
        actual,
        expected,
    )


def _events(db, finding_id: int):
    return (
        db.query(FindingEvent)
        .filter(
            FindingEvent.finding_id == finding_id,
            FindingEvent.event_type == SLA_CHANGE_EVENT_TYPE,
        )
        .all()
    )


@pytest.fixture()
def org(db, org_factory):
    organization, _ = org_factory(
        "recalc-org", "recalcuser", "recalc@example.com"
    )
    return organization


# ── backfill ────────────────────────────────────────────────────────────────


def test_backfill_resolution_levels_and_scope(db, org):
    base = datetime.now(UTC) - timedelta(days=2)
    default_policy, _ = _make_policy(
        db, org, [("high", 10), ("critical", 3)], name="Default", default=True
    )
    assigned_policy, _ = _make_policy(
        db, org, [("high", 2)], name="Assigned"
    )

    default_asset = _asset(db, org, "default")
    assigned_asset = _asset(db, org, "assigned")
    db.add(
        SlaPolicyAssignment(
            organization_id=org.id,
            asset_id=assigned_asset.id,
            policy_id=assigned_policy.id,
        )
    )
    db.commit()

    default_finding = _finding(
        db, org, default_asset, first_seen_at=base, created_at=base
    )
    assigned_finding = _finding(
        db, org, assigned_asset, first_seen_at=base, created_at=base
    )
    accepted = _finding(
        db,
        org,
        default_asset,
        status="accepted_risk",
        first_seen_at=base,
        created_at=base,
    )
    dismissed = _finding(
        db,
        org,
        default_asset,
        status="resolved",
        first_seen_at=base,
        created_at=base,
    )

    # An org with no default uses the built-in constants (high = 14 days).
    fallback_org = Organization(name="fallback-org")
    db.add(fallback_org)
    db.flush()
    fallback_asset = _asset(db, fallback_org, "fallback")
    fallback_finding = _finding(
        db, fallback_org, fallback_asset, first_seen_at=base, created_at=base
    )

    other_org = Organization(name="other-org")
    db.add(other_org)
    db.flush()
    other_asset = _asset(db, other_org, "other")
    other_finding = _finding(
        db, other_org, other_asset, first_seen_at=base, created_at=base
    )

    run = _run(db, org, MODE_BACKFILL)
    assert run.status == "completed"
    assert run.scanned == 3
    assert run.written == 3
    # resolved is the only ineligible finding in this organization.
    assert run.ineligible == 1

    fallback_run = _run(db, fallback_org, MODE_BACKFILL)
    assert fallback_run.written == 1

    db.refresh(default_finding)
    db.refresh(assigned_finding)
    db.refresh(accepted)
    db.refresh(dismissed)
    db.refresh(fallback_finding)
    db.refresh(other_finding)

    assert default_finding.due_date == base + timedelta(days=10)
    assert default_finding.sla_policy_id == default_policy.id
    assert default_finding.sla_evaluation["resolution_source"] == "org_default"
    assert default_finding.sla_evaluation["anchor_source"] == "first_seen_at"

    assert assigned_finding.due_date == base + timedelta(days=2)
    assert assigned_finding.sla_policy_id == assigned_policy.id
    assert (
        assigned_finding.sla_evaluation["resolution_source"]
        == "asset_assignment"
    )

    assert accepted.due_date == base + timedelta(days=10)
    assert accepted.status == "accepted_risk"

    assert dismissed.due_date is None
    assert dismissed.sla_evaluated_at is None
    assert dismissed.sla_evaluation is None

    assert fallback_finding.due_date == base + timedelta(days=14)
    assert fallback_finding.sla_policy_id is None
    assert (
        fallback_finding.sla_evaluation["resolution_source"]
        == "fallback_constants"
    )

    assert other_finding.due_date is None
    assert other_finding.sla_evaluated_at is None


def test_backfill_legacy_finding_anchors_at_job_now(db, org):
    _make_policy(db, org, [("high", 14)], default=True)
    asset = _asset(db, org)
    finding = _finding(db, org, asset, first_seen_at=None, created_at=None)
    # The column has a server_default, so clear it explicitly to model a
    # legacy row that predates both timestamps.
    from sqlalchemy import text

    db.execute(
        text("UPDATE findings SET created_at = NULL WHERE id = :id"),
        {"id": finding.id},
    )
    db.commit()
    db.refresh(finding)
    assert finding.created_at is None

    run = _run(db, org, MODE_BACKFILL)
    db.refresh(finding)

    assert finding.sla_evaluation["anchor_source"] == "evaluated_at"
    _assert_near(
        finding.due_date, _utc(run.started_at) + timedelta(days=14)
    )
    # It must not be retroactively overdue, so no baseline alert.
    assert finding.sla_alerted_at is None
    assert run.baselined == 0


def test_backfill_baselining(db, org):
    _make_policy(db, org, [("high", 14), ("low", 30)], default=True)
    asset = _asset(db, org)
    now = datetime.now(UTC)
    preexisting_alert = now - timedelta(days=90)

    overdue = _finding(
        db,
        org,
        asset,
        severity="high",
        first_seen_at=now - timedelta(days=20),
        created_at=now - timedelta(days=20),
    )
    future = _finding(
        db,
        org,
        asset,
        severity="low",
        first_seen_at=now - timedelta(days=1),
        created_at=now - timedelta(days=1),
    )
    already_alerted = _finding(
        db,
        org,
        asset,
        severity="high",
        first_seen_at=now - timedelta(days=20),
        created_at=now - timedelta(days=20),
        sla_alerted_at=preexisting_alert,
    )

    run = _run(db, org, MODE_BACKFILL)
    db.refresh(overdue)
    db.refresh(future)
    db.refresh(already_alerted)

    assert run.would_baseline == 1  # only the NULL overdue one is baselined
    assert run.baselined == 1
    assert _utc(overdue.sla_alerted_at) == _utc(run.started_at)
    assert future.sla_alerted_at is None
    assert _utc(already_alerted.sla_alerted_at) == _utc(preexisting_alert)


# ── recalculate ─────────────────────────────────────────────────────────────


def test_recalculate_policy_change_emits_one_event(db, org):
    policy, _ = _make_policy(db, org, [("high", 14)], default=True)
    asset = _asset(db, org)
    base = datetime.now(UTC) - timedelta(days=30)
    finding = _finding(db, org, asset, first_seen_at=base, created_at=base)

    _run(db, org, MODE_BACKFILL)
    db.refresh(finding)
    old_due = finding.due_date
    assert old_due == base + timedelta(days=14)

    _add_version(db, policy, [("high", 7)])
    run = _run(db, org, MODE_RECALCULATE)

    db.refresh(finding)
    assert run.status == "completed"
    assert run.would_change == 1
    assert run.written == 1
    assert finding.due_date == base + timedelta(days=7)
    assert finding.sla_evaluation["reason"] == MODE_RECALCULATE
    assert finding.sla_evaluation["run_id"] == str(run.id)

    events = _events(db, finding.id)
    assert len(events) == 1
    details = __import__("json").loads(events[0].comment)
    assert details["reason"] == MODE_RECALCULATE
    assert _utc(datetime.fromisoformat(details["old_due_date"])) == _utc(
        old_due
    )
    assert _utc(datetime.fromisoformat(details["new_due_date"])) == _utc(
        finding.due_date
    )

    # Re-running is a cheap no-op.
    second = _run(db, org, MODE_RECALCULATE)
    assert second.would_change == 0
    assert second.written == 0
    assert second.unchanged == 1
    assert len(_events(db, finding.id)) == 1


def test_recalculate_preserves_reopen_anchor(db, org):
    _make_policy(db, org, [("high", 14)], name="Default", default=True)
    policy = (
        db.query(SlaPolicy)
        .filter(SlaPolicy.organization_id == org.id)
        .one()
    )
    asset = _asset(db, org)
    base = datetime.now(UTC) - timedelta(days=30)
    finding = _finding(
        db, org, asset, status="resolved", first_seen_at=base, created_at=base
    )
    db.refresh(finding)
    finding.status = "open"
    bundle = resolve_for_asset(db, org.id, asset.id)
    reopened_at = datetime.now(UTC) - timedelta(days=2)
    change = apply_reopen(
        bundle,
        organization_id=org.id,
        severity=finding.severity,
        category=finding.category,
        reopened_at=reopened_at,
        existing_due_at=finding.due_date,
        existing_policy_id=finding.sla_policy_id,
        existing_policy_version_id=finding.sla_policy_version_id,
    )
    for key, value in change.patch.items():
        setattr(finding, key, value)
    db.commit()

    _add_version(db, policy, [("high", 7)])
    run = _run(db, org, MODE_RECALCULATE)
    db.refresh(finding)

    assert run.status == "completed"
    _assert_near(finding.due_date, reopened_at + timedelta(days=7))
    assert finding.sla_evaluation["anchor_source"] == "reopen"


def test_recalculate_unchanged_is_not_written_and_drift_is_repaired(db, org):
    _make_policy(
        db, org, [("high", 14), ("critical", 14)], default=True
    )
    asset = _asset(db, org)
    base = datetime.now(UTC) - timedelta(days=3)
    finding = _finding(db, org, asset, first_seen_at=base, created_at=base)

    _run(db, org, MODE_BACKFILL)
    db.refresh(finding)
    evaluated_at = finding.sla_evaluated_at

    unchanged = _run(db, org, MODE_RECALCULATE)
    db.refresh(finding)
    assert unchanged.unchanged == 1
    assert unchanged.written == 0
    assert finding.sla_evaluated_at == evaluated_at

    # Simulate a severity write that bypassed snapshot repair (drift).
    finding.severity = "critical"
    db.commit()

    repaired = _run(db, org, MODE_RECALCULATE)
    db.refresh(finding)
    assert repaired.snapshot_severity_drift == 1
    assert repaired.written == 1
    assert finding.sla_evaluation["evaluated"]["severity"] == "critical"

    settled = _run(db, org, MODE_RECALCULATE)
    assert settled.snapshot_severity_drift == 0
    assert settled.written == 0


# ── dry run ─────────────────────────────────────────────────────────────────


def test_dry_run_writes_nothing_and_matches_the_real_run(db, org):
    policy, _ = _make_policy(
        db, org, [("high", 14), ("low", 30)], default=True
    )
    asset = _asset(db, org)
    now = datetime.now(UTC)
    overdue = _finding(
        db,
        org,
        asset,
        severity="high",
        first_seen_at=now - timedelta(days=20),
        created_at=now - timedelta(days=20),
    )
    future = _finding(
        db,
        org,
        asset,
        severity="low",
        first_seen_at=now - timedelta(days=1),
        created_at=now - timedelta(days=1),
    )

    dry = _run(db, org, MODE_BACKFILL, dry_run=True)
    db.refresh(overdue)
    db.refresh(future)
    assert dry.written == 0
    assert dry.baselined == 0
    assert overdue.due_date is None
    assert overdue.sla_evaluated_at is None
    assert future.due_date is None
    assert _events(db, overdue.id) == []

    real = _run(db, org, MODE_BACKFILL)
    assert real.would_set == dry.would_set == 2
    assert real.would_baseline == dry.would_baseline == 1
    assert real.baselined == dry.would_baseline
    assert real.written == dry.would_set

    _add_version(db, policy, [("high", 3), ("low", 5)])
    dry_recalc = _run(db, org, MODE_RECALCULATE, dry_run=True)
    real_recalc = _run(db, org, MODE_RECALCULATE)
    assert dry_recalc.would_change == real_recalc.would_change
    assert dry_recalc.unchanged == real_recalc.unchanged
    assert (
        dry_recalc.snapshot_severity_drift
        == real_recalc.snapshot_severity_drift
    )
    assert dry_recalc.written == 0
    assert real_recalc.written == 2


# ── pinning / resumability / concurrency ────────────────────────────────────


def test_bundle_is_pinned_for_the_whole_run(db, org, monkeypatch):
    policy, _ = _make_policy(db, org, [("high", 14)], default=True)
    first_asset = _asset(db, org, "one")
    second_asset = _asset(db, org, "two")
    base = datetime.now(UTC) - timedelta(days=10)
    first = _finding(
        db, org, first_asset, first_seen_at=base, created_at=base
    )
    second = _finding(
        db, org, second_asset, first_seen_at=base, created_at=base
    )

    original = recalc._process_batch
    calls = {"count": 0}

    def wrapper(db_session, run_id, bundles, default_bundle, now):
        finished = original(
            db_session, run_id, bundles, default_bundle, now
        )
        calls["count"] += 1
        if calls["count"] == 1:
            _add_version(db_session, policy, [("high", 1)], version_number=2)
        return finished

    monkeypatch.setattr(recalc, "_process_batch", wrapper)
    run = _run(db, org, MODE_BACKFILL, batch_size=1)

    db.refresh(first)
    db.refresh(second)
    assert run.status == "completed"
    # The mid-run activation is ignored: both findings used version 1.
    assert first.due_date == base + timedelta(days=14)
    assert second.due_date == base + timedelta(days=14)
    assert first.sla_policy_version_id != policy.active_version_id


def test_run_resumes_after_failure_and_redelivery_is_a_noop(db, org, monkeypatch):
    _make_policy(db, org, [("high", 14)], default=True)
    asset = _asset(db, org)
    base = datetime.now(UTC) - timedelta(days=1)
    findings = [
        _finding(
            db,
            org,
            asset,
            first_seen_at=base,
            created_at=base,
            title=f"f{i}",
            dedupe_key=f"k{i}",
        )
        for i in range(3)
    ]

    run = create_run(
        db,
        organization_id=org.id,
        mode=MODE_BACKFILL,
        batch_size=1,
    )
    db.commit()

    original = recalc._process_batch
    calls = {"count": 0}

    def failing(db_session, run_id, bundles, default_bundle, now):
        finished = original(
            db_session, run_id, bundles, default_bundle, now
        )
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError("simulated crash")
        return finished

    monkeypatch.setattr(recalc, "_process_batch", failing)
    with pytest.raises(RuntimeError):
        execute_run(db, run.id)
    db.expire_all()
    failed = db.get(type(run), run.id)
    assert failed.status == "failed"
    assert failed.cursor_finding_id is not None
    assert failed.written == 1

    monkeypatch.setattr(recalc, "_process_batch", original)
    resumed = execute_run(db, run.id)
    db.expire_all()
    resumed = db.get(type(run), run.id)
    assert resumed.status == "completed"
    assert resumed.written == 3
    for finding in findings:
        db.refresh(finding)
        assert finding.due_date is not None
        assert finding.sla_evaluated_at is not None

    # A redelivered task sees a completed run and does nothing.
    counts = (resumed.scanned, resumed.written, resumed.baselined)
    again = execute_run(db, run.id)
    db.expire_all()
    again = db.get(type(run), run.id)
    assert again.status == "completed"
    assert (again.scanned, again.written, again.baselined) == counts
    assert len(_events(db, findings[0].id)) == 0


def _second_session(db) -> Session:
    return sessionmaker(bind=db.get_bind(), expire_on_commit=False)()


def test_lock_timeout_marks_run_failed_and_resume_completes(db, org, monkeypatch):
    _make_policy(db, org, [("high", 14)], default=True)
    asset = _asset(db, org)
    base = datetime.now(UTC) - timedelta(days=1)
    finding = _finding(db, org, asset, first_seen_at=base, created_at=base)

    run = create_run(
        db, organization_id=org.id, mode=MODE_BACKFILL, batch_size=10
    )
    db.commit()

    monkeypatch.setattr(recalc, "LOCK_TIMEOUT", "50ms")
    monkeypatch.setattr(recalc, "MAX_BATCH_RETRIES", 1)

    blocker = _second_session(db)
    try:
        blocker.query(Finding).filter(Finding.id == finding.id).with_for_update().first()
        failed = execute_run(db, run.id)
        db.expire_all()
        failed = db.get(type(run), run.id)
        assert failed.status == "failed"
        assert failed.error_detail == "lock_timeout"
        assert failed.written == 0
    finally:
        blocker.rollback()
        blocker.close()

    resumed = execute_run(db, run.id)
    db.expire_all()
    resumed = db.get(type(run), run.id)
    assert resumed.status == "completed"
    assert resumed.written == 1
    db.refresh(finding)
    assert finding.due_date is not None


def test_concurrent_reopen_is_not_lost(db, org, monkeypatch):
    _make_policy(db, org, [("high", 14)], default=True)
    asset = _asset(db, org)
    base = datetime.now(UTC) - timedelta(days=30)
    finding = _finding(db, org, asset, first_seen_at=base, created_at=base)
    _run(db, org, MODE_BACKFILL)
    db.refresh(finding)

    run = create_run(
        db, organization_id=org.id, mode=MODE_RECALCULATE, batch_size=10
    )
    db.commit()

    monkeypatch.setattr(recalc, "LOCK_TIMEOUT", "50ms")
    monkeypatch.setattr(recalc, "MAX_BATCH_RETRIES", 1)

    reopened_at = datetime.now(UTC) - timedelta(hours=1)
    other = _second_session(db)
    try:
        locked = (
            other.query(Finding)
            .filter(Finding.id == finding.id)
            .with_for_update()
            .one()
        )
        bundle = resolve_for_asset(other, org.id, asset.id)
        change = apply_reopen(
            bundle,
            organization_id=org.id,
            severity=locked.severity,
            category=locked.category,
            reopened_at=reopened_at,
            existing_due_at=locked.due_date,
            existing_policy_id=locked.sla_policy_id,
            existing_policy_version_id=locked.sla_policy_version_id,
        )
        for key, value in change.patch.items():
            setattr(locked, key, value)
        # The job must not win this lock; it records a resumable failure.
        failed = execute_run(db, run.id)
        db.expire_all()
        failed = db.get(type(run), run.id)
        assert failed.status == "failed"
        other.commit()
    finally:
        other.close()

    resumed = execute_run(db, run.id)
    db.expire_all()
    resumed = db.get(type(run), run.id)
    assert resumed.status == "completed"
    assert resumed.written == 0  # the reopen result is already current

    db.refresh(finding)
    _assert_near(finding.due_date, reopened_at + timedelta(days=14))
    assert finding.sla_evaluation["anchor_source"] == "reopen"


def test_concurrent_escalation_is_not_lost(db, org, monkeypatch):
    _make_policy(db, org, [("high", 14), ("critical", 3)], default=True)
    asset = _asset(db, org)
    base = datetime.now(UTC) - timedelta(days=1)
    finding = _finding(db, org, asset, first_seen_at=base, created_at=base)
    _run(db, org, MODE_BACKFILL)
    db.refresh(finding)

    run = create_run(
        db, organization_id=org.id, mode=MODE_RECALCULATE, batch_size=10
    )
    db.commit()

    monkeypatch.setattr(recalc, "LOCK_TIMEOUT", "50ms")
    monkeypatch.setattr(recalc, "MAX_BATCH_RETRIES", 1)

    changed_at = datetime.now(UTC) - timedelta(hours=1)
    other = _second_session(db)
    try:
        locked = (
            other.query(Finding)
            .filter(Finding.id == finding.id)
            .with_for_update()
            .one()
        )
        bundle = resolve_for_asset(other, org.id, asset.id)
        change = apply_severity_change(
            bundle,
            organization_id=org.id,
            old_severity=locked.severity,
            new_severity="critical",
            category=locked.category,
            changed_at=changed_at,
            existing_due_at=locked.due_date,
            existing_policy_id=locked.sla_policy_id,
            existing_policy_version_id=locked.sla_policy_version_id,
        )
        assert change is not None
        locked.severity = "critical"
        for key, value in change.patch.items():
            setattr(locked, key, value)
        failed = execute_run(db, run.id)
        db.expire_all()
        failed = db.get(type(run), run.id)
        assert failed.status == "failed"
        other.commit()
    finally:
        other.close()

    resumed = execute_run(db, run.id)
    db.expire_all()
    resumed = db.get(type(run), run.id)
    assert resumed.status == "completed"

    db.refresh(finding)
    # Recalculation reuses the escalation anchor, so the escalated deadline
    # survives instead of being silently rewound to first_seen_at.
    _assert_near(finding.due_date, changed_at + timedelta(days=3))
    assert finding.sla_evaluation["anchor_source"] == "severity_change"


# ── query bounds and event rules ────────────────────────────────────────────


def _count_batch_statements(db, org, asset, run):
    bundles = resolve_for_assets(db, org.id, asset_ids=[asset.id])
    default_bundle = resolve_for_org(db, org.id)
    now = datetime.now(UTC)
    run.status = "running"
    run.started_at = now
    db.commit()

    statements: list[str] = []

    def listener(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    engine = db.get_bind()
    event.listen(engine, "before_cursor_execute", listener)
    try:
        finished = recalc._process_batch(
            db, run.id, bundles, default_bundle, now
        )
    finally:
        event.remove(engine, "before_cursor_execute", listener)
    assert finished is True
    return len(statements)


def test_batch_query_count_is_bounded(db, org_factory):
    counts = {}
    for size in (1, 40):
        org, _ = org_factory(
            f"q-org-{size}", f"quser{size}", f"q{size}@example.com"
        )
        _make_policy(db, org, [("high", 14)], default=True)
        asset = _asset(db, org, f"asset-{size}")
        base = datetime.now(UTC) - timedelta(days=1)
        for index in range(size):
            _finding(
                db,
                org,
                asset,
                first_seen_at=base,
                created_at=base,
                title=f"q-{size}-{index}",
                dedupe_key=f"q-{size}-{index}",
            )
        run = create_run(
            db,
            organization_id=org.id,
            mode=MODE_BACKFILL,
            batch_size=size + 1,
        )
        db.commit()
        counts[size] = _count_batch_statements(db, org, asset, run)

    # The statement count must not scale with the number of findings.
    assert counts[40] <= counts[1] + 2, counts
    assert counts[40] < 15, counts


def test_events_only_for_changed_non_null_due_dates(db, org):
    policy, _ = _make_policy(db, org, [("high", 14)], default=True)
    asset = _asset(db, org)
    base = datetime.now(UTC) - timedelta(days=3)
    finding = _finding(db, org, asset, first_seen_at=base, created_at=base)

    _run(db, org, MODE_BACKFILL)
    assert _events(db, finding.id) == []

    # Remove the old deadline: a recalculate result change has no old due to
    # report, so it must not emit an event.
    finding.due_date = None
    db.commit()
    _run(db, org, MODE_RECALCULATE)
    assert _events(db, finding.id) == []

    # A real policy change with a non-NULL old due emits exactly one event.
    _add_version(db, policy, [("high", 5)])
    _run(db, org, MODE_RECALCULATE)
    assert len(_events(db, finding.id)) == 1


# ── abandoned runs are terminal (Phase 4b.6 Slice 0) ───────────────────────

_RUN_SNAPSHOT_FIELDS = (
    "status",
    "error_detail",
    "cursor_finding_id",
    "started_at",
    "finished_at",
    "scanned",
    "would_set",
    "would_change",
    "would_baseline",
    "unchanged",
    "ineligible",
    "snapshot_severity_drift",
    "written",
    "baselined",
    "updated_at",
)


def _backdate_run(db, run_id, minutes: int = 31) -> None:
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


def _run_snapshot(db, run_id) -> dict:
    db.expire_all()
    run = db.get(SlaRecalculationRun, run_id)
    return {field: getattr(run, field) for field in _RUN_SNAPSHOT_FIELDS}


def _findings_snapshot(db, findings) -> list[tuple]:
    db.expire_all()
    rows = []
    for finding in findings:
        fresh = db.get(Finding, finding.id)
        rows.append(
            (
                fresh.id,
                fresh.status,
                fresh.due_date,
                fresh.sla_evaluated_at,
                fresh.sla_alerted_at,
                fresh.sla_evaluation,
                fresh.sla_policy_version_id,
            )
        )
    return rows


def _assert_abandoned_noop(db, run_id, findings) -> None:
    before_run = _run_snapshot(db, run_id)
    before_findings = _findings_snapshot(db, findings)

    returned = execute_run(db, run_id)
    assert returned.status == "failed"
    assert returned.error_detail == "abandoned"

    result = recalculate_sla_deadlines.apply(args=[str(run_id)]).get()
    assert result["status"] == "failed"
    assert result["written"] == before_run["written"]
    assert result["baselined"] == before_run["baselined"]

    assert _run_snapshot(db, run_id) == before_run
    assert _findings_snapshot(db, findings) == before_findings


@pytest.mark.parametrize("dry_run", [False, True], ids=["real", "dry-run"])
def test_abandoned_run_is_terminal_across_replacement_states(
    db, org, dry_run
):
    _make_policy(db, org, [("high", 14)], default=True)
    asset = _asset(db, org)
    base = datetime.now(UTC) - timedelta(days=1)
    findings = [
        _finding(
            db,
            org,
            asset,
            first_seen_at=base,
            created_at=base,
            title=f"abandoned-{i}",
            dedupe_key=f"abandoned-{i}",
        )
        for i in range(2)
    ]
    abandoned = create_run(
        db,
        organization_id=org.id,
        mode=MODE_BACKFILL,
        dry_run=dry_run,
        batch_size=1,
    )
    db.commit()
    _backdate_run(db, abandoned.id)
    replacement = create_run(
        db,
        organization_id=org.id,
        mode=MODE_BACKFILL,
        dry_run=dry_run,
        batch_size=1,
    )
    db.commit()
    db.expire_all()
    stale = db.get(SlaRecalculationRun, abandoned.id)
    assert stale.status == "failed"
    assert stale.error_detail == "abandoned"
    assert stale.started_at is None

    # Replacement is pending: abandoned run stays untouched.
    _assert_abandoned_noop(db, abandoned.id, findings)

    # Replacement is running: abandoned run stays untouched.
    rep = db.get(SlaRecalculationRun, replacement.id)
    rep.status = "running"
    db.commit()
    _assert_abandoned_noop(db, abandoned.id, findings)

    # Replacement completes: abandoned run still stays untouched.
    execute_run(db, replacement.id)
    db.expire_all()
    rep = db.get(SlaRecalculationRun, replacement.id)
    assert rep.status == "completed"
    _assert_abandoned_noop(db, abandoned.id, findings)


@pytest.mark.parametrize("dry_run", [False, True], ids=["real", "dry-run"])
def test_live_worker_stops_at_next_batch_after_abandonment(
    db, org, monkeypatch, dry_run
):
    _make_policy(db, org, [("high", 14)], default=True)
    asset = _asset(db, org)
    base = datetime.now(UTC) - timedelta(days=1)
    findings = [
        _finding(
            db,
            org,
            asset,
            first_seen_at=base,
            created_at=base,
            title=f"live-{i}",
            dedupe_key=f"live-{i}",
        )
        for i in range(3)
    ]
    run = create_run(
        db,
        organization_id=org.id,
        mode=MODE_BACKFILL,
        dry_run=dry_run,
        batch_size=1,
    )
    db.commit()

    original = recalc._process_batch
    second = _second_session(db)
    calls = {"n": 0}
    all_results: list = []
    replacement_ids: list = []
    try:

        def wrapper(db_session, run_id, bundles, default_bundle, now):
            calls["n"] += 1
            if calls["n"] == 2:
                # Abandon the live run from a second session between batches.
                second.execute(
                    text(
                        "UPDATE sla_recalculation_runs "
                        "SET updated_at = now() - make_interval(mins => 31) "
                        "WHERE id = :run_id"
                    ),
                    {"run_id": run_id},
                )
                replacement = create_run(
                    second,
                    organization_id=org.id,
                    mode=MODE_BACKFILL,
                    batch_size=1,
                )
                second.commit()
                replacement_ids.append(replacement.id)
            result = original(
                db_session, run_id, bundles, default_bundle, now
            )
            all_results.append(result)
            return result

        monkeypatch.setattr(recalc, "_process_batch", wrapper)
        execute_run(db, run.id)
    finally:
        second.close()

    assert calls["n"] == 2, (calls, all_results)
    assert all_results == [False, ABANDONED], all_results
    assert len(replacement_ids) == 1 and replacement_ids[0] != run.id
    db.expire_all()
    stopped = db.get(SlaRecalculationRun, run.id)
    assert stopped.status == "failed"
    assert stopped.error_detail == "abandoned"
    assert stopped.scanned == 1
    assert stopped.cursor_finding_id == findings[0].id
    # The second batch never ran: no writes to the remaining findings.
    db.expire_all()
    first = db.get(Finding, findings[0].id)
    second_finding = db.get(Finding, findings[1].id)
    third = db.get(Finding, findings[2].id)
    assert second_finding.due_date is None
    assert second_finding.sla_evaluated_at is None
    assert third.due_date is None
    assert third.sla_evaluated_at is None
    if dry_run:
        assert first.due_date is None
        assert stopped.written == 0
    else:
        assert first.due_date is not None
        assert stopped.written == 1
    replacement_row = db.get(SlaRecalculationRun, replacement_ids[0])
    assert replacement_row.status == "pending"


def test_error_after_abandonment_does_not_overwrite_error_detail(
    db, org, monkeypatch
):
    _make_policy(db, org, [("high", 14)], default=True)
    asset = _asset(db, org)
    base = datetime.now(UTC) - timedelta(days=1)
    findings = [
        _finding(
            db,
            org,
            asset,
            first_seen_at=base,
            created_at=base,
            title=f"err-{i}",
            dedupe_key=f"err-{i}",
        )
        for i in range(2)
    ]
    run = create_run(
        db, organization_id=org.id, mode=MODE_BACKFILL, batch_size=1
    )
    db.commit()

    original = recalc._process_batch
    second = _second_session(db)
    calls = {"n": 0}
    try:

        def wrapper(db_session, run_id, bundles, default_bundle, now):
            calls["n"] += 1
            if calls["n"] == 2:
                second.execute(
                    text(
                        "UPDATE sla_recalculation_runs "
                        "SET updated_at = now() - make_interval(mins => 31) "
                        "WHERE id = :run_id"
                    ),
                    {"run_id": run_id},
                )
                create_run(
                    second,
                    organization_id=org.id,
                    mode=MODE_BACKFILL,
                    batch_size=1,
                )
                second.commit()
                raise RuntimeError("simulated error after abandonment")
            return original(
                db_session, run_id, bundles, default_bundle, now
            )

        monkeypatch.setattr(recalc, "_process_batch", wrapper)
        with pytest.raises(RuntimeError):
            execute_run(db, run.id)
    finally:
        second.close()

    db.expire_all()
    failed = db.get(SlaRecalculationRun, run.id)
    assert failed.status == "failed"
    assert failed.error_detail == "abandoned"
    assert failed.scanned == 1
    assert failed.cursor_finding_id == findings[0].id
    db.expire_all()
    untouched = db.get(Finding, findings[1].id)
    assert untouched.due_date is None
    assert untouched.sla_evaluated_at is None


def test_abandonment_waits_for_batch_run_lock(db, org):
    """``_process_batch`` holds the run row lock through its commit, so
    ``create_run`` cannot abandon the run in the middle of a batch commit.
    """
    _make_policy(db, org, [("high", 14)], default=True)
    asset = _asset(db, org)
    base = datetime.now(UTC) - timedelta(days=1)
    _finding(db, org, asset, first_seen_at=base, created_at=base)
    run = create_run(
        db, organization_id=org.id, mode=MODE_BACKFILL, batch_size=1
    )
    db.commit()
    _backdate_run(db, run.id)

    worker = _second_session(db)
    other = _second_session(db)
    try:
        # A batch holds the run row lock until its commit.
        locked = (
            worker.query(SlaRecalculationRun)
            .filter(SlaRecalculationRun.id == run.id)
            .with_for_update()
            .one()
        )
        locked.status = "running"
        worker.flush()

        # Abandonment must wait for the same run row lock.
        other.execute(text("SET LOCAL lock_timeout = '100ms'"))
        with pytest.raises(OperationalError):
            create_run(
                other,
                organization_id=org.id,
                mode=MODE_BACKFILL,
                batch_size=1,
            )
        other.rollback()
        db.expire_all()
        still = db.get(SlaRecalculationRun, run.id)
        # The worker's uncommitted batch has not been bypassed: ``create_run``
        # timed out on the row lock instead of abandoning mid-batch.
        assert still.status == "pending"
        assert still.error_detail is None

        worker.commit()

        # Once the batch lock is released, the stale run is abandoned and a
        # replacement is created; the abandoned row is final from then on.
        _backdate_run(db, run.id)
        replacement = create_run(
            db, organization_id=org.id, mode=MODE_BACKFILL, batch_size=1
        )
        db.commit()
        db.expire_all()
        abandoned = db.get(SlaRecalculationRun, run.id)
        assert abandoned.status == "failed"
        assert abandoned.error_detail == "abandoned"
        assert replacement.id != run.id
    finally:
        worker.close()
        other.close()
