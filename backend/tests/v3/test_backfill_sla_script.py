"""scripts/backfill_sla.py contract (Phase 4b.5, Slice 6)."""

from __future__ import annotations

import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from models import Asset, Finding, Organization
from services.findings.sla_seed import seed_default_sla_policy

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts" / "backfill_sla.py"
UTC = timezone.utc


@pytest.fixture(scope="module")
def script():
    spec = importlib.util.spec_from_file_location("backfill_sla", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _asset(db, org):
    asset = Asset(organization_id=org.id, name=f"asset-{org.id}")
    db.add(asset)
    db.commit()
    return asset


def _finding(db, org, asset) -> Finding:
    finding = Finding(
        organization_id=org.id,
        asset_id=asset.id,
        title="script finding",
        severity="high",
        category="test",
        dedupe_key=f"script-{org.id}",
        status="open",
        version=1,
        first_seen_at=datetime.now(UTC) - timedelta(days=1),
        created_at=datetime.now(UTC) - timedelta(days=1),
    )
    db.add(finding)
    db.commit()
    return finding


def test_seeds_then_backfills_and_dry_run_writes_no_findings(
    db, org_factory, script
):
    org, _ = org_factory(
        "script-org", "scriptuser", "script@example.com"
    )
    assert org.default_sla_policy_id is None
    asset = _asset(db, org)
    finding = _finding(db, org, asset)

    dry = script._run_one_org(db, org.id, dry_run=True, batch_size=100)
    db.expire_all()
    db.refresh(org)
    db.refresh(finding)
    assert dry["seeded"] is True
    assert dry["status"] == "completed"
    assert dry["would_set"] == 1
    assert dry["written"] == 0
    assert org.default_sla_policy_id is not None
    assert finding.due_date is None
    assert finding.sla_evaluated_at is None

    real = script._run_one_org(db, org.id, dry_run=False, batch_size=100)
    db.refresh(finding)
    assert real["seeded"] is False
    assert real["written"] == 1
    assert finding.due_date is not None

    again = script._run_one_org(db, org.id, dry_run=False, batch_size=100)
    assert again["seeded"] is False
    assert again["scanned"] == 0
    assert again["written"] == 0


def test_already_seeded_org_is_not_reseeded(db, org_factory, script):
    org, _ = org_factory(
        "seeded-org", "seededuser", "seeded@example.com"
    )
    seed_default_sla_policy(db, org.id)
    db.commit()
    db.refresh(org)
    existing = org.default_sla_policy_id

    result = script._run_one_org(db, org.id, dry_run=True, batch_size=10)
    db.refresh(org)
    assert result["seeded"] is False
    assert org.default_sla_policy_id == existing


def test_one_org_failure_does_not_stop_the_rest(
    db, org_factory, script, monkeypatch, capsys
):
    first, _ = org_factory("script-a", "scripta", "scripta@example.com")
    second, _ = org_factory("script-b", "scriptb", "scriptb@example.com")
    db.commit()
    calls: list[int] = []

    def fake_run(db_session, org_id, *, dry_run, batch_size):
        calls.append(org_id)
        if org_id == first.id:
            raise RuntimeError("boom")
        return {
            "organization_id": org_id,
            "seeded": False,
            "resumed": False,
            "run_id": "run",
            "status": "completed",
            "dry_run": dry_run,
            "scanned": 0,
            "would_set": 0,
            "would_baseline": 0,
            "written": 0,
            "baselined": 0,
            "unchanged": 0,
            "ineligible": 0,
            "snapshot_severity_drift": 0,
            "error_detail": None,
        }

    monkeypatch.setattr(script, "_run_one_org", fake_run)
    rc = script.main(["--dry-run"])
    out = capsys.readouterr()
    assert rc == 1
    assert set(calls) == {first.id, second.id}
    assert f"org={first.id} FAILED" in out.err
    assert f"org={second.id} seeded=False" in out.out
    assert "1 failed" in out.out


def test_org_id_filters_and_batch_size_is_forwarded(
    db, org_factory, script, monkeypatch
):
    org, _ = org_factory(
        "script-only", "scriptonly", "scriptonly@example.com"
    )
    db.commit()
    seen: list[tuple[int, int]] = []

    def fake_run(db_session, org_id, *, dry_run, batch_size):
        seen.append((org_id, batch_size))
        return {
            "organization_id": org_id,
            "seeded": False,
            "resumed": False,
            "run_id": "run",
            "status": "completed",
            "dry_run": dry_run,
            "scanned": 0,
            "would_set": 0,
            "would_baseline": 0,
            "written": 0,
            "baselined": 0,
            "unchanged": 0,
            "ineligible": 0,
            "snapshot_severity_drift": 0,
            "error_detail": None,
        }

    monkeypatch.setattr(script, "_run_one_org", fake_run)
    rc = script.main(
        ["--org-id", str(org.id), "--dry-run", "--batch-size", "7"]
    )
    assert rc == 0
    assert seen == [(org.id, 7)]


def test_unknown_org_id_processes_nothing(db, script):
    assert script.main(["--org-id", "99999999"]) == 0
