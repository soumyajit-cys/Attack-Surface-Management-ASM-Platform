"""Phase 4b.4 consumer status semantics.

Covers dashboard, asset counts/graph, findings list/detail, CSV/ZIP exports,
PDF summaries, risk aggregation/recalculation, alert guards, digests, and
discovery new-only alert dispatch.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest

from models import (
    AlertSeverity,
    Asset,
    EmailDigestConfig,
    Finding,
    Organization,
    ScanHistory,
)
from models.finding_event import FindingEvent
from models.risk_score import RiskScore

STATUSES = ["open", "in_progress", "accepted_risk", "resolved", "false_positive"]


def _seed_org_with_asset(db, org_factory, tag):
    org, user = org_factory(
        f"Phase4b4 {tag}", f"p4b4_{tag}", f"p4b4_{tag}@example.com"
    )
    asset = Asset(organization_id=org.id, name=f"{tag}.example.com", criticality="prod")
    db.add(asset)
    db.flush()
    return org, user, asset


def _add_finding(db, org, asset, title, status="open", severity="high"):
    finding = Finding(
        organization_id=org.id,
        asset_id=asset.id,
        title=title,
        severity=severity,
        category="test",
        status=status,
        created_at=datetime.now(timezone.utc),
        first_seen_at=datetime.now(timezone.utc),
        last_seen_at=datetime.now(timezone.utc),
    )
    db.add(finding)
    db.flush()
    return finding


def _seed_one_per_status(db, org_factory, tag):
    org, user, asset = _seed_org_with_asset(db, org_factory, tag)
    findings = {
        status: _add_finding(db, org, asset, f"{tag} {status}", status=status)
        for status in STATUSES
    }
    db.commit()
    return org, user, asset, findings


# ── Dashboard ────────────────────────────────────────────────────────────────

def test_dashboard_status_counts_and_tenant_isolation(
    client, db, org_factory, auth_headers
):
    org_a, _, _, _ = _seed_one_per_status(db, org_factory, "dash_a")
    org_b, _, _, _ = _seed_one_per_status(db, org_factory, "dash_b")
    db.commit()

    body = client.get(
        "/api/v1/dashboard", headers=auth_headers("p4b4_dash_a")
    ).json()

    assert body["findings"] == 5
    assert body["total_findings_all_time"] == 5
    assert body["risk_bearing_findings"] == 3  # open + in_progress + accepted_risk
    assert body["actionable_findings"] == 2  # open + in_progress
    assert body["findings_by_status"] == {
        "open": 1,
        "in_progress": 1,
        "accepted_risk": 1,
        "resolved": 1,
        "false_positive": 1,
    }
    # Existing severity buckets keep their original (all-status) semantics.
    assert body["high"] == 5


# ── Assets ───────────────────────────────────────────────────────────────────

def test_asset_counts_and_graph_use_risk_bearing(
    client, db, org_factory, auth_headers
):
    org, _, asset, _ = _seed_one_per_status(db, org_factory, "asset_a")
    db.commit()
    headers = auth_headers("p4b4_asset_a")

    item = client.get("/api/v1/assets", headers=headers).json()["items"][0]
    assert item["findings_count"] == 5  # preserved all-status meaning
    assert item["findings_count_active"] == 2
    assert item["findings_count_accepted_risk"] == 1
    assert item["findings_count_resolved"] == 1
    assert item["findings_count_false_positive"] == 1

    graph = client.get(f"/api/v1/assets/{asset.id}/graph", headers=headers).json()
    finding_nodes = [n for n in graph["nodes"] if n["type"] == "finding"]
    assert len(finding_nodes) == 3  # risk-bearing only
    assert {n["data"]["status"] for n in finding_nodes} == {
        "open",
        "in_progress",
        "accepted_risk",
    }


# ── Findings list/detail ─────────────────────────────────────────────────────

def test_findings_list_fields_and_status_filters(
    client, db, org_factory, auth_headers
):
    _seed_one_per_status(db, org_factory, "list_a")
    db.commit()
    headers = auth_headers("p4b4_list_a")

    body = client.get("/api/v1/findings", headers=headers).json()
    assert body["total"] == 5
    for item in body["items"]:
        assert item["status"] in STATUSES
        assert "version" in item and item["version"] >= 1
        assert "assigned_to" in item
        assert "resolved_at" in item
        assert "first_seen_at" in item
        assert "last_seen_at" in item

    single = client.get(
        "/api/v1/findings?status=resolved", headers=headers
    ).json()
    assert single["total"] == 1
    assert single["items"][0]["status"] == "resolved"

    repeated = client.get(
        "/api/v1/findings?status=open&status=in_progress", headers=headers
    ).json()
    assert repeated["total"] == 2

    comma = client.get(
        "/api/v1/findings?status=open,in_progress", headers=headers
    ).json()
    assert comma["total"] == 2

    invalid = client.get("/api/v1/findings?status=bogus", headers=headers)
    assert invalid.status_code == 422

    # Tenant scope survives filtering.
    other = client.get(
        "/api/v1/findings?status=open", headers=headers
    ).json()
    assert all("list_a" in i["title"] for i in other["items"])


def test_finding_detail_workflow_fields(client, db, org_factory, auth_headers):
    _, _, _, findings = _seed_one_per_status(db, org_factory, "detail_a")
    db.commit()
    finding = findings["accepted_risk"]
    body = client.get(
        f"/api/v1/findings/{finding.id}", headers=auth_headers("p4b4_detail_a")
    ).json()
    assert body["status"] == "accepted_risk"
    assert body["version"] >= 1
    assert "assigned_to" in body
    assert "resolved_at" in body
    assert "first_seen_at" in body
    assert "last_seen_at" in body


# ── CSV / ZIP ────────────────────────────────────────────────────────────────

def test_findings_csv_all_statuses_default_and_filter(
    client, db, org_factory, auth_headers
):
    _seed_one_per_status(db, org_factory, "csv_a")
    db.commit()
    headers = auth_headers("p4b4_csv_a")

    response = client.post(
        "/api/v1/reports/export/findings/csv", json={}, headers=headers
    )
    assert response.status_code == 200, response.text[:200]
    rows = list(csv.reader(io.StringIO(response.text)))
    header = rows[0]
    for column in (
        "Status",
        "Assigned To",
        "Resolved At",
        "First Seen",
        "Last Seen",
    ):
        assert column in header
    # Existing column order is preserved as a prefix.
    assert header[:9] == [
        "Finding ID",
        "Asset Name",
        "Asset ID",
        "Title",
        "Severity",
        "Category",
        "Description",
        "Recommendation",
        "Created At",
    ]
    assert len(rows) - 1 == 5
    statuses = {row[header.index("Status")] for row in rows[1:]}
    assert statuses == set(STATUSES)

    filtered = client.post(
        "/api/v1/reports/export/findings/csv",
        json={"status": ["resolved"]},
        headers=headers,
    )
    filtered_rows = list(csv.reader(io.StringIO(filtered.text)))
    assert len(filtered_rows) - 1 == 1
    assert filtered_rows[1][header.index("Status")] == "resolved"

    invalid = client.post(
        "/api/v1/reports/export/findings/csv",
        json={"status": ["bogus"]},
        headers=headers,
    )
    assert invalid.status_code == 422


def test_assets_csv_appends_status_breakdown(
    client, db, org_factory, auth_headers
):
    _seed_one_per_status(db, org_factory, "csv_asset_a")
    db.commit()
    response = client.post(
        "/api/v1/reports/export/assets/csv",
        json={},
        headers=auth_headers("p4b4_csv_asset_a"),
    )
    assert response.status_code == 200, response.text[:200]
    rows = list(csv.reader(io.StringIO(response.text)))
    header = rows[0]
    assert header[-4:] == [
        "Active Findings",
        "Accepted Risk",
        "Resolved",
        "False Positive",
    ]
    assert rows[1][header.index("Active Findings")] == "2"
    assert rows[1][header.index("Accepted Risk")] == "1"
    assert rows[1][header.index("Resolved")] == "1"
    assert rows[1][header.index("False Positive")] == "1"


# ── PDF ──────────────────────────────────────────────────────────────────────

class _RecordingPDF:
    """Minimal stand-in that records rendered strings and their text colors."""

    def __init__(self, *args, **kwargs):
        self.texts: list[str] = []
        self.current_color: tuple[int, int, int] | None = None
        self.colored_texts: list[
            tuple[str, tuple[int, int, int] | None]
        ] = []

    def alias_nb_pages(self, *a, **k):
        pass

    def set_auto_page_break(self, *a, **k):
        pass

    def add_page(self, *a, **k):
        pass

    def set_font(self, *a, **k):
        pass

    def set_text_color(self, r=None, g=None, b=None, *a, **k):
        if r is not None and g is not None and b is not None:
            self.current_color = (r, g, b)

    def set_draw_color(self, *a, **k):
        pass

    def line(self, *a, **k):
        pass

    def ln(self, *a, **k):
        pass

    def section_title(self, title):
        self.texts.append(str(title))

    def body_text(self, text):
        self.texts.append(str(text))

    def cell(self, w=0, h=0, text="", *a, **k):
        if text:
            self.texts.append(str(text))
            self.colored_texts.append((str(text), self.current_color))

    def output(self):
        return b"%PDF-1.4 fake"


def test_pdf_executive_summary_status_semantics(
    db, org_factory, monkeypatch
):
    from services.reporting import pdf_report

    org, _, asset = _seed_org_with_asset(db, org_factory, "pdf_a")
    _add_finding(db, org, asset, "pdf open", status="open", severity="critical")
    _add_finding(db, org, asset, "pdf accepted", status="accepted_risk", severity="high")
    _add_finding(db, org, asset, "pdf resolved", status="resolved", severity="critical")
    _add_finding(db, org, asset, "pdf false", status="false_positive", severity="high")
    db.commit()

    recorder = _RecordingPDF()
    monkeypatch.setattr(pdf_report, "PDFReport", lambda *a, **k: recorder)
    pdf_report.generate_executive_summary(db, org.id)

    joined = "\n".join(recorder.texts)
    assert "Finding Status Summary" in joined
    assert "Accepted Risk: 1" in joined
    assert "Resolved: 1" in joined
    assert "False Positive: 1" in joined
    # Top findings exclude resolved/false-positive but keep accepted-risk.
    assert "pdf accepted" in joined
    assert "pdf resolved" not in joined
    assert "pdf false" not in joined


def test_pdf_executive_summary_no_findings_does_not_crash(
    db, org_factory
):
    """Regression for the old undefined ``color_map`` in the scan loop."""
    org, _, asset = _seed_org_with_asset(db, org_factory, "pdf_empty")
    db.add(
        ScanHistory(
            organization_id=org.id,
            asset_id=asset.id,
            target=asset.name,
            status="completed",
        )
    )
    db.commit()

    from services.reporting.pdf_report import generate_executive_summary

    result = generate_executive_summary(db, org.id)
    assert bytes(result).startswith(b"%PDF")


def test_pdf_executive_summary_assigns_severity_colors(
    db, org_factory, monkeypatch
):
    """Every severity heading uses its own color and row text resets to body."""
    from services.reporting import pdf_report

    org, _, asset = _seed_org_with_asset(db, org_factory, "pdf_colors")
    for severity in ["critical", "high", "medium", "low", "info"]:
        _add_finding(
            db, org, asset, f"{severity} item", status="open", severity=severity
        )
    db.commit()

    recorder = _RecordingPDF()
    monkeypatch.setattr(pdf_report, "PDFReport", lambda *a, **k: recorder)
    pdf_report.generate_executive_summary(db, org.id)

    rendered = dict(recorder.colored_texts)
    expected = {
        "critical": (220, 38, 38),
        "high": (234, 88, 12),
        "medium": (245, 158, 11),
        "low": (16, 185, 129),
        "info": (107, 114, 128),
    }
    for severity, color in expected.items():
        heading = f"{severity.upper()} (1 findings)"
        assert heading in rendered
        assert rendered[heading] == color
        # The finding row underneath resets to the default body color.
        assert rendered[f"  - {severity} item ({asset.name})"] == (30, 30, 30)


def test_pdf_detail_enforces_organization(db, org_factory):
    org, _, asset = _seed_org_with_asset(db, org_factory, "pdf_detail_a")
    other, _, _ = _seed_org_with_asset(db, org_factory, "pdf_detail_b")
    finding = _add_finding(db, org, asset, "pdf detail", status="resolved")
    db.commit()

    from services.reporting.pdf_report import generate_finding_detail_pdf

    with pytest.raises(ValueError):
        generate_finding_detail_pdf(db, finding.id, other.id)

    result = generate_finding_detail_pdf(db, finding.id, org.id)
    assert bytes(result).startswith(b"%PDF")


# ── Risk ─────────────────────────────────────────────────────────────────────

def test_risk_aggregation_excludes_dismissed(db, org_factory):
    org, _, asset = _seed_org_with_asset(db, org_factory, "risk_a")
    _add_finding(db, org, asset, "r1", status="resolved", severity="critical")
    _add_finding(db, org, asset, "r2", status="false_positive", severity="critical")
    db.commit()

    from services.scoring.risk_engine import recalculate_asset_risk_score

    assert recalculate_asset_risk_score(db, asset.id) == 0.0
    db.commit()
    stored = db.query(RiskScore).filter(RiskScore.asset_id == asset.id).first()
    assert stored is not None
    assert stored.score == 0.0


def test_risk_aggregation_includes_accepted_risk(db, org_factory):
    org, _, asset = _seed_org_with_asset(db, org_factory, "risk_b")
    _add_finding(db, org, asset, "r1", status="accepted_risk", severity="critical")
    db.commit()

    from services.scoring.risk_engine import recalculate_asset_risk_score

    assert recalculate_asset_risk_score(db, asset.id) > 0.0


def test_patch_status_recalculates_risk_same_transaction(
    client, db, org_factory, auth_headers
):
    org, _, asset = _seed_org_with_asset(db, org_factory, "risk_patch")
    finding = _add_finding(db, org, asset, "patch me", status="open", severity="critical")
    db.commit()

    from services.scoring.risk_engine import recalculate_asset_risk_score

    assert recalculate_asset_risk_score(db, asset.id) > 0.0
    db.commit()
    db.refresh(finding)

    headers = auth_headers("p4b4_risk_patch")
    response = client.patch(
        f"/api/v1/findings/{finding.id}",
        json={"status": "resolved"},
        headers={**headers, "If-Match": str(finding.version)},
    )
    assert response.status_code == 200, response.text

    db.expire_all()
    stored = db.query(RiskScore).filter(RiskScore.asset_id == asset.id).first()
    assert stored.score == 0.0
    refreshed = db.query(Finding).filter(Finding.id == finding.id).first()
    assert refreshed.status == "resolved"
    assert refreshed.resolved_at is not None


def test_bulk_status_recalculates_risk_for_changed_assets(
    client, db, org_factory, auth_headers
):
    org, _, asset = _seed_org_with_asset(db, org_factory, "risk_bulk")
    f1 = _add_finding(db, org, asset, "b1", status="open", severity="critical")
    f2 = _add_finding(db, org, asset, "b2", status="in_progress", severity="high")
    db.commit()
    db.refresh(f1)
    db.refresh(f2)

    from services.scoring.risk_engine import recalculate_asset_risk_score

    assert recalculate_asset_risk_score(db, asset.id) > 0.0
    db.commit()

    response = client.post(
        "/api/v1/findings/bulk/status",
        json={
            "items": [
                {"id": f1.id, "version": f1.version},
                {"id": f2.id, "version": f2.version},
            ],
            "status": "resolved",
        },
        headers=auth_headers("p4b4_risk_bulk"),
    )
    assert response.status_code == 200, response.text

    db.expire_all()
    stored = db.query(RiskScore).filter(RiskScore.asset_id == asset.id).first()
    assert stored.score == 0.0


def test_patch_recalculation_failure_rolls_back_status_and_risk(
    client, db, org_factory, auth_headers, monkeypatch
):
    """A recalc exception after mutation must roll back status, version,
    audit event and RiskScore writes from the same transaction."""
    from services.scoring import risk_engine
    from services.scoring.risk_engine import (
        recalculate_asset_risk_score as real_recalculate,
    )

    org, _, asset = _seed_org_with_asset(db, org_factory, "risk_patch_fail")
    finding = _add_finding(
        db, org, asset, "patch recalc fail", status="open", severity="critical"
    )
    db.commit()
    db.refresh(finding)
    finding_id = finding.id
    original_version = finding.version

    assert real_recalculate(db, asset.id) > 0.0
    db.commit()
    db.expire_all()
    baseline = (
        db.query(RiskScore).filter(RiskScore.asset_id == asset.id).one().score
    )
    assert baseline > 0.0
    assert (
        db.query(FindingEvent)
        .filter(
            FindingEvent.finding_id == finding_id,
            FindingEvent.event_type == "status_change",
        )
        .count()
        == 0
    )

    def recalculate_then_fail(db_session, asset_id, *a, **k):
        real_recalculate(db_session, asset_id, *a, **k)
        raise RuntimeError("risk recalculation failed")

    monkeypatch.setattr(
        risk_engine, "recalculate_asset_risk_score", recalculate_then_fail
    )

    with pytest.raises(RuntimeError):
        client.patch(
            f"/api/v1/findings/{finding_id}",
            json={"status": "resolved"},
            headers={
                **auth_headers("p4b4_risk_patch_fail"),
                "If-Match": str(original_version),
            },
        )

    db.expire_all()
    refreshed = db.query(Finding).filter(Finding.id == finding_id).one()
    assert refreshed.status == "open"
    assert refreshed.version == original_version
    assert refreshed.resolved_at is None
    assert (
        db.query(FindingEvent)
        .filter(
            FindingEvent.finding_id == finding_id,
            FindingEvent.event_type == "status_change",
        )
        .count()
        == 0
    )
    stored = db.query(RiskScore).filter(RiskScore.asset_id == asset.id).one()
    assert stored.score == baseline


def test_bulk_recalculation_failure_rolls_back_every_item(
    client, db, org_factory, auth_headers, monkeypatch
):
    """A recalc exception mid-batch must roll back every finding and both
    RiskScore writes, even though recalc ran for each changed asset."""
    from services.scoring import risk_engine
    from services.scoring.risk_engine import (
        recalculate_asset_risk_score as real_recalculate,
    )

    org, _, asset_a = _seed_org_with_asset(db, org_factory, "risk_bulk_fail_a")
    asset_b = Asset(
        organization_id=org.id,
        name="risk_bulk_fail_b.example.com",
        criticality="prod",
    )
    db.add(asset_b)
    db.flush()
    f1 = _add_finding(
        db, org, asset_a, "bulk fail a", status="open", severity="critical"
    )
    f2 = _add_finding(
        db, org, asset_b, "bulk fail b", status="open", severity="critical"
    )
    db.commit()
    db.refresh(f1)
    db.refresh(f2)
    versions = {f1.id: f1.version, f2.id: f2.version}

    for asset in (asset_a, asset_b):
        assert real_recalculate(db, asset.id) > 0.0
    db.commit()
    db.expire_all()
    baselines = {
        asset.id: db.query(RiskScore)
        .filter(RiskScore.asset_id == asset.id)
        .one()
        .score
        for asset in (asset_a, asset_b)
    }
    assert all(score > 0.0 for score in baselines.values())

    calls: list[int] = []

    def recalculate_then_fail(db_session, asset_id, *a, **k):
        real_recalculate(db_session, asset_id, *a, **k)
        calls.append(asset_id)
        if len(calls) == 2:
            raise RuntimeError("bulk risk recalculation failed")

    monkeypatch.setattr(
        risk_engine, "recalculate_asset_risk_score", recalculate_then_fail
    )

    with pytest.raises(RuntimeError):
        client.post(
            "/api/v1/findings/bulk/status",
            json={
                "items": [
                    {"id": f1.id, "version": versions[f1.id]},
                    {"id": f2.id, "version": versions[f2.id]},
                ],
                "status": "resolved",
            },
            headers=auth_headers("p4b4_risk_bulk_fail_a"),
        )

    # Both assets were recalculated (each to zero) before the failure.
    assert sorted(calls) == sorted([asset_a.id, asset_b.id])

    db.expire_all()
    for finding in (f1, f2):
        refreshed = db.query(Finding).filter(Finding.id == finding.id).one()
        assert refreshed.status == "open"
        assert refreshed.version == versions[finding.id]
        assert refreshed.resolved_at is None
        assert (
            db.query(FindingEvent)
            .filter(
                FindingEvent.finding_id == finding.id,
                FindingEvent.event_type == "status_change",
            )
            .count()
            == 0
        )
    for asset in (asset_a, asset_b):
        stored = db.query(RiskScore).filter(RiskScore.asset_id == asset.id).one()
        assert stored.score == baselines[asset.id]


def test_patch_assignment_only_does_not_recalculate_risk(
    client, db, org_factory, auth_headers, monkeypatch
):
    from services.scoring import risk_engine

    org, user, asset = _seed_org_with_asset(db, org_factory, "risk_assign_only")
    finding = _add_finding(
        db, org, asset, "assign only", status="open", severity="critical"
    )
    db.commit()
    db.refresh(finding)
    original_version = finding.version

    def must_not_recalculate(*a, **k):
        raise AssertionError(
            "assignment-only update must not recalculate risk"
        )

    monkeypatch.setattr(
        risk_engine, "recalculate_asset_risk_score", must_not_recalculate
    )

    response = client.patch(
        f"/api/v1/findings/{finding.id}",
        json={"assigned_to": user.id},
        headers={
            **auth_headers("p4b4_risk_assign_only"),
            "If-Match": str(original_version),
        },
    )
    assert response.status_code == 200, response.text

    db.expire_all()
    refreshed = db.query(Finding).filter(Finding.id == finding.id).one()
    assert refreshed.assigned_to == user.id
    assert refreshed.version == original_version + 1
    assert refreshed.status == "open"


def test_bulk_assignment_only_does_not_recalculate_risk(
    client, db, org_factory, auth_headers, monkeypatch
):
    from services.scoring import risk_engine

    org, user, asset = _seed_org_with_asset(db, org_factory, "risk_bulk_assign")
    finding = _add_finding(
        db, org, asset, "bulk assign", status="open", severity="critical"
    )
    db.commit()
    db.refresh(finding)
    original_version = finding.version

    def must_not_recalculate(*a, **k):
        raise AssertionError(
            "bulk assignment must not recalculate risk"
        )

    monkeypatch.setattr(
        risk_engine, "recalculate_asset_risk_score", must_not_recalculate
    )

    response = client.post(
        "/api/v1/findings/bulk/assign",
        json={
            "items": [{"id": finding.id, "version": original_version}],
            "assigned_to": user.id,
        },
        headers=auth_headers("p4b4_risk_bulk_assign"),
    )
    assert response.status_code == 200, response.text

    db.expire_all()
    refreshed = db.query(Finding).filter(Finding.id == finding.id).one()
    assert refreshed.assigned_to == user.id
    assert refreshed.version == original_version + 1
    assert refreshed.status == "open"


def test_noop_status_update_does_not_recalculate_risk(
    client, db, org_factory, auth_headers, monkeypatch
):
    from services.scoring import risk_engine

    org, _, asset = _seed_org_with_asset(db, org_factory, "risk_noop")
    finding = _add_finding(
        db, org, asset, "noop", status="open", severity="critical"
    )
    db.commit()
    db.refresh(finding)
    original_version = finding.version

    def must_not_recalculate(*a, **k):
        raise AssertionError("no-op status update must not recalculate risk")

    monkeypatch.setattr(
        risk_engine, "recalculate_asset_risk_score", must_not_recalculate
    )

    response = client.patch(
        f"/api/v1/findings/{finding.id}",
        json={"status": "open"},
        headers={
            **auth_headers("p4b4_risk_noop"),
            "If-Match": str(original_version),
        },
    )
    assert response.status_code == 200, response.text

    db.expire_all()
    refreshed = db.query(Finding).filter(Finding.id == finding.id).one()
    assert refreshed.status == "open"
    assert refreshed.version == original_version
    assert (
        db.query(FindingEvent)
        .filter(FindingEvent.finding_id == finding.id)
        .count()
        == 0
    )


def test_failed_status_mutation_does_not_update_risk(
    client, db, org_factory, auth_headers
):
    org, _, asset = _seed_org_with_asset(db, org_factory, "risk_rollback")
    finding = _add_finding(db, org, asset, "rollback", status="resolved", severity="critical")
    db.commit()
    db.refresh(finding)

    from services.scoring.risk_engine import recalculate_asset_risk_score

    # Asset has only a dismissed finding -> zero risk.
    assert recalculate_asset_risk_score(db, asset.id) == 0.0
    db.commit()

    # resolved -> false_positive is not a valid transition; nothing mutates.
    response = client.patch(
        f"/api/v1/findings/{finding.id}",
        json={"status": "false_positive", "justification": "nope"},
        headers={**auth_headers("p4b4_risk_rollback"), "If-Match": str(finding.version)},
    )
    assert response.status_code == 422
    db.expire_all()
    refreshed = db.query(Finding).filter(Finding.id == finding.id).first()
    assert refreshed.status == "resolved"
    stored = db.query(RiskScore).filter(RiskScore.asset_id == asset.id).first()
    assert stored.score == 0.0


# ── Alerts / digests ─────────────────────────────────────────────────────────

def _fake_finding(status):
    from types import SimpleNamespace

    return SimpleNamespace(
        id=1,
        organization_id=1,
        asset_id=1,
        title="fake",
        severity="high",
        category="test",
        description="d",
        recommendation="r",
        status=status,
    )


@pytest.mark.parametrize("status", ["resolved", "false_positive"])
def test_finding_alert_dispatch_skips_dismissed(db, org_factory, monkeypatch, status):
    from services.alerts import alerting_service

    org, _ = org_factory("Alert Guard", "alert_guard", "alert_guard@example.com")
    called = AsyncMock()
    monkeypatch.setattr(alerting_service, "send_slack_alert", called)

    from types import SimpleNamespace

    asset = SimpleNamespace(id=1, organization_id=org.id, name="a.example.com")
    import asyncio

    asyncio.run(alerting_service.process_finding_alerts(db, _fake_finding(status), asset))
    called.assert_not_called()


def test_email_digest_excludes_dismissed_and_labels_accepted(
    db, org_factory, monkeypatch
):
    from services.alerts import alerting_service

    org, _, asset = _seed_org_with_asset(db, org_factory, "digest_a")
    _add_finding(db, org, asset, "digest open", status="open")
    _add_finding(db, org, asset, "digest accepted", status="accepted_risk")
    _add_finding(db, org, asset, "digest resolved", status="resolved")
    _add_finding(db, org, asset, "digest false", status="false_positive")
    config = EmailDigestConfig(
        organization_id=org.id,
        frequency="weekly",
        recipient_emails="to@example.com",
        min_severity=AlertSeverity.INFO,
        is_active=True,
    )
    db.add(config)
    db.commit()

    sent: list[str] = []
    monkeypatch.setattr(
        alerting_service, "send_email", lambda to, subject, html: sent.append(html) or True
    )

    import asyncio

    assert asyncio.run(alerting_service.send_email_digest(db, config)) is True
    html = sent[0]
    assert "digest open" in html
    assert "digest accepted" in html
    assert "(accepted_risk)" in html
    assert "digest resolved" not in html
    assert "digest false" not in html


def test_scheduler_digest_risk_bearing_totals_and_status_summary(
    db, org_factory
):
    from tasks.scheduler_tasks import _build_digest_body

    org, _, asset = _seed_org_with_asset(db, org_factory, "sched_digest")
    _add_finding(db, org, asset, "s open", status="open")
    _add_finding(db, org, asset, "s progress", status="in_progress")
    _add_finding(db, org, asset, "s accepted", status="accepted_risk")
    _add_finding(db, org, asset, "s resolved", status="resolved")
    _add_finding(db, org, asset, "s false", status="false_positive")
    config = EmailDigestConfig(
        organization_id=org.id,
        frequency="weekly",
        recipient_emails="to@example.com",
        min_severity="info",
        is_active=True,
    )
    db.add(config)
    db.commit()

    body = _build_digest_body(db, config, datetime.now(timezone.utc))
    assert "Total findings: 3" in body
    assert "Findings by status:" in body
    assert "RESOLVED: 1" in body
    assert "FALSE_POSITIVE: 1" in body
    assert "ACCEPTED_RISK: 1" in body


# ── Discovery dispatch / upsert preservation ─────────────────────────────────

def _make_scan(db, org, asset):
    scan = ScanHistory(
        organization_id=org.id,
        asset_id=asset.id,
        target=asset.name,
        status="running",
    )
    db.add(scan)
    db.flush()
    return scan


def _summary():
    return {
        "open_port_numbers": [],
        "ssl_findings": [],
        "header_findings": [],
        "email_security_findings": [],
        "takeover_findings": [],
        "tech_fingerprint_findings": [],
        "exposed_services_findings": [],
    }


def test_discovery_only_dispatches_new_findings(
    db, org_factory, monkeypatch
):
    from tasks import discovery_tasks

    org, _, asset = _seed_org_with_asset(db, org_factory, "disc_a")
    scan = _make_scan(db, org, asset)
    db.commit()

    monkeypatch.setattr(
        discovery_tasks,
        "generate_findings",
        lambda **kwargs: [
            {
                "title": "New header issue",
                "severity": "high",
                "category": "headers",
                "dedupe_key": "headers:one",
            }
        ],
    )
    dispatched = AsyncMock()
    monkeypatch.setattr(discovery_tasks, "process_finding_alerts", dispatched)

    first = discovery_tasks._generate_and_persist_findings(
        db, scan, asset.id, _summary()
    )
    db.commit()
    assert len(first) == 1

    second = discovery_tasks._generate_and_persist_findings(
        db, scan, asset.id, _summary()
    )
    db.commit()
    assert second == []

    discovery_tasks._dispatch_alerts_for_findings(db, first, asset.id, org.id)
    discovery_tasks._dispatch_alerts_for_findings(db, second, asset.id, org.id)
    assert dispatched.await_count == 1


@pytest.mark.parametrize("status", ["resolved", "false_positive", "accepted_risk"])
def test_upsert_preserves_workflow_status(db, org_factory, monkeypatch, status):
    from tasks import discovery_tasks

    org, _, asset = _seed_org_with_asset(db, org_factory, f"upsert_{status}")
    scan = _make_scan(db, org, asset)
    db.commit()

    monkeypatch.setattr(
        discovery_tasks,
        "generate_findings",
        lambda **kwargs: [
            {
                "title": "Workflow finding",
                "severity": "high",
                "category": "headers",
                "dedupe_key": f"headers:{status}",
            }
        ],
    )

    created = discovery_tasks._generate_and_persist_findings(
        db, scan, asset.id, _summary()
    )
    db.commit()
    assert len(created) == 1

    finding = db.query(Finding).filter(Finding.id == created[0].id).first()
    finding.status = status
    db.commit()

    rescanned = discovery_tasks._generate_and_persist_findings(
        db, scan, asset.id, _summary()
    )
    db.commit()
    assert rescanned == []

    db.refresh(finding)
    assert finding.status == status


# ── FindingEvent remains canonical ───────────────────────────────────────────

def test_patch_status_writes_finding_event(
    client, db, org_factory, auth_headers
):
    org, _, asset = _seed_org_with_asset(db, org_factory, "event_a")
    finding = _add_finding(db, org, asset, "event me", status="open")
    db.commit()
    db.refresh(finding)

    response = client.patch(
        f"/api/v1/findings/{finding.id}",
        json={"status": "in_progress"},
        headers={**auth_headers("p4b4_event_a"), "If-Match": str(finding.version)},
    )
    assert response.status_code == 200, response.text
    events = db.query(FindingEvent).filter(FindingEvent.finding_id == finding.id).all()
    assert [e.event_type for e in events] == ["status_change"]
    assert events[0].new_value == "in_progress"
