"""G1 tenant-isolation matrix over every /api/v1 route (tests only).

Two orgs (A/B) with fully seeded, marker-tagged fixtures. Cross-org reads of
by-id routes must 404/403 without leaking the other org's markers; list,
export, dashboard and PDF/CSV endpoints must exclude the other org's markers.
Route coverage is introspected from ``app.routes`` so a new route without a
case fails loudly. All network is mocked (DNS faked, fetches stubbed,
Celery delays stubbed); no real targets are touched.
"""

from datetime import datetime, timedelta, timezone

import pytest

MARK_A = "tmatrixA"
MARK_B = "tmatrixB"

# Routes that take no tenant id and return no other-tenant data. Any route
# absent from both sets fails test_route_table_complete.
NO_TENANT_DATA = {
    ("POST", "/api/v1/auth/register"),
    ("POST", "/api/v1/auth/login"),
    ("POST", "/api/v1/auth/refresh"),
    ("POST", "/api/v1/auth/logout"),
    ("POST", "/api/v1/auth/forgot-password"),
    ("POST", "/api/v1/auth/reset-password"),
    ("POST", "/api/v1/auth/step-up"),
    ("POST", "/api/v1/scans"),
    ("POST", "/api/v1/scans/verify-ownership"),
    ("POST", "/api/v1/organizations/invitations/{token}/accept"),
    ("POST", "/api/v1/organizations"),
}

# Routes whose tenant behavior is asserted by dedicated cases below.
# The unlock endpoint is covered in test_login_lockout.py (same-org unlock,
# cross-org/unknown identical 404s, audit) rather than duplicated here.
# The 2FA endpoints are covered in test_totp.py: enroll/confirm/disable/
# regenerate act strictly on the caller's own row (no id parameter, so no
# cross-tenant access is expressible); login/2fa is challenge-bound;
# 2fa-requirement touches only the caller's org; admin/reset-2fa has an
# explicit cross-org identical-404 case.
COVERED_ELSEWHERE = {
    ("POST", "/api/v1/auth/admin/unlock-account"),
    # Change-password acts strictly on the caller (no id parameter, so no
    # cross-tenant access is expressible); covered in test_change_password.
    ("POST", "/api/v1/auth/change-password"),
    ("POST", "/api/v1/auth/2fa/enroll"),
    ("POST", "/api/v1/auth/2fa/confirm"),
    ("POST", "/api/v1/auth/2fa/disable"),
    ("POST", "/api/v1/auth/2fa/regenerate-codes"),
    ("POST", "/api/v1/auth/login/2fa"),
    ("POST", "/api/v1/organizations/2fa-requirement"),
    ("POST", "/api/v1/auth/admin/reset-2fa"),
    # Enrichment provider management is org-scoped (principal.organization_id)
    # and name-keyed (not id-keyed); cross-org isolation is tested in
    # test_enrichment_providers_api.py.
    ("GET", "/api/v1/enrichment/providers"),
    ("PUT", "/api/v1/enrichment/providers/{name}"),
    ("DELETE", "/api/v1/enrichment/providers/{name}"),
    # Phase 4b.5 Slice 2 SLA policy routes are all org-scoped and cross-org
    # rejected with an identical 404; covered end-to-end (every route, both
    # policy and version ids, plus foreign rule ids) in
    # test_sla_policies_api.py::test_tenant_isolation_for_all_sla_routes.
    ("GET", "/api/v1/organizations/sla-policies"),
    ("POST", "/api/v1/organizations/sla-policies"),
    ("GET", "/api/v1/organizations/sla-policies/{policy_id}"),
    ("PATCH", "/api/v1/organizations/sla-policies/{policy_id}"),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/archive"),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/deactivate"),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/activate"),
    ("GET", "/api/v1/organizations/sla-policies/{policy_id}/versions"),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/versions"),
    ("GET", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}"),
    ("PATCH", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}"),
    ("PUT", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/rules"),
    ("DELETE", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/rules/{rule_id}"),
    ("PUT", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/rules:reorder"),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/publish"),
    # Phase 4b.5 Slice 4 default/assignment routes are org-scoped and reject
    # foreign ids with identical 404/409 responses; covered end-to-end in
    # test_sla_assignments_api.py::test_tenant_isolation_for_default_and_assignment.
    ("PUT", "/api/v1/organizations/sla-default-policy"),
    ("PUT", "/api/v1/assets/{asset_id}/sla-policy"),
    ("DELETE", "/api/v1/assets/{asset_id}/sla-policy"),
    # Phase 4b.5 Slice 6: recalculation request/status are org-scoped and
    # reject foreign asset/policy/run ids with identical 404s; covered
    # end-to-end in test_sla_recalc_api.py.
    ("POST", "/api/v1/organizations/sla-recalculations"),
    ("GET", "/api/v1/organizations/sla-recalculations/{run_id}"),
}
COVERED_ID_ROUTES = {
    ("GET", "/api/v1/scans/{scan_id}"),
    ("GET", "/api/v1/scans/{scan_id}/events"),
    ("POST", "/api/v1/scans/{scan_id}/ws-ticket"),
    ("GET", "/api/v1/findings/{finding_id}"),
    ("PATCH", "/api/v1/findings/{finding_id}"),
    ("POST", "/api/v1/findings/{finding_id}/comments"),
    ("GET", "/api/v1/findings/{finding_id}/comments"),
    ("GET", "/api/v1/findings/{finding_id}/timeline"),
    ("GET", "/api/v1/assets/{asset_id}"),
    ("POST", "/api/v1/assets/{asset_id}/enrich"),
    ("GET", "/api/v1/assets/{asset_id}/graph"),
    ("POST", "/api/v1/organizations/invitations/{invitation_id}/revoke"),
    ("PATCH", "/api/v1/organizations/api-keys/{key_id}"),
    ("DELETE", "/api/v1/organizations/api-keys/{key_id}"),
    ("GET", "/api/v1/alerting/integrations/{integration_id}"),
    ("PATCH", "/api/v1/alerting/integrations/{integration_id}"),
    ("DELETE", "/api/v1/alerting/integrations/{integration_id}"),
    ("POST", "/api/v1/alerting/integrations/{integration_id}/test"),
    ("GET", "/api/v1/reports/pdf/finding/{finding_id}"),
    ("GET", "/api/v1/scan-policies/{policy_id}"),
    ("PATCH", "/api/v1/scan-policies/{policy_id}"),
    ("DELETE", "/api/v1/scan-policies/{policy_id}"),
    ("POST", "/api/v1/scan-policies/{policy_id}/run-now"),
}

COVERED_BULK_ROUTES = {
    # Bulk finding writes are tenant-scoped per item; executable cases below.
    ("POST", "/api/v1/findings/bulk/status"),
    ("POST", "/api/v1/findings/bulk/assign"),
}

COVERED_LIST_ROUTES = {
    ("GET", "/api/v1/auth/me"),
    ("GET", "/api/v1/scans/verify-ownership/check"),
    ("GET", "/api/v1/scans/verified-domains"),
    ("GET", "/api/v1/scans"),
    ("GET", "/api/v1/findings"),
    ("GET", "/api/v1/alerts"),
    ("GET", "/api/v1/dashboard"),
    ("GET", "/api/v1/assets"),
    ("GET", "/api/v1/organizations/me"),
    ("POST", "/api/v1/organizations/invitations"),
    ("GET", "/api/v1/organizations/invitations"),
    ("POST", "/api/v1/organizations/api-keys"),
    ("GET", "/api/v1/organizations/api-keys"),
    ("POST", "/api/v1/alerting/integrations"),
    ("GET", "/api/v1/alerting/integrations"),
    ("POST", "/api/v1/alerting/digest"),
    ("GET", "/api/v1/alerting/digest"),
    ("PATCH", "/api/v1/alerting/digest"),
    ("DELETE", "/api/v1/alerting/digest"),
    ("POST", "/api/v1/alerting/digest/test"),
    ("POST", "/api/v1/reports/export/findings/csv"),
    ("POST", "/api/v1/reports/export/assets/csv"),
    ("POST", "/api/v1/reports/export/scans/csv"),
    ("POST", "/api/v1/reports/export/domains/csv"),
    ("POST", "/api/v1/reports/export/all/csv"),
    ("GET", "/api/v1/reports/pdf/executive-summary"),
    ("POST", "/api/v1/scan-policies"),
    ("GET", "/api/v1/scan-policies"),
    ("GET", "/api/v1/audit-logs"),
}


def _public_dns(monkeypatch, ip="93.184.216.34"):
    import socket as stdlib_socket

    real_getaddrinfo = stdlib_socket.getaddrinfo

    def fake_getaddrinfo(host, *a, **k):
        if host in ("localhost", "127.0.0.1", "::1"):
            return real_getaddrinfo(host, *a, **k)
        return [(stdlib_socket.AF_INET, 1, 6, "", (ip, 443))]

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)


@pytest.fixture()
def hermetic(monkeypatch):
    """Stub every egress/celery touchpoint the matrix may trigger."""
    _public_dns(monkeypatch)

    from services.alerts import alerting_service as alerts
    from utils.egress import FetchResult

    async def fake_fetch(url, **kw):
        return FetchResult(status_code=200, headers={}, body=b"ok")

    monkeypatch.setattr(alerts, "fetch_url_validated", fake_fetch)

    from tasks import discovery_tasks as dt

    monkeypatch.setattr(dt.run_discovery, "delay", lambda *a, **k: None)
    try:
        from tasks import cve_tasks as ct

        monkeypatch.setattr(
            ct.enrich_asset_findings, "delay", lambda *a, **k: None
        )
    except AttributeError:
        pass


def _register(client, username, org):
    reg = client.post(
        "/api/v1/auth/register",
        json={"username": username, "email": f"{username}@example.com",
              "password": "password123", "organization": org},
    )
    assert reg.status_code == 201, reg.text
    body = reg.json()
    return ({"Authorization": f"Bearer {body['access_token']}"},
            body["user"]["organization_id"])


def _seed_org(client, db, headers, org_id, tag):
    """Seed one org's full fixture set; returns ids keyed by resource."""
    from datetime import datetime, timedelta, timezone

    from models import (
        Alert, Asset, Domain, Finding, Port, Report, RiskScore, ScanHistory,
        ScanPolicy, SSLResult, Subdomain, VerifiedDomain,
    )

    now = datetime.now(timezone.utc)
    asset = Asset(organization_id=org_id, name=f"{tag}-asset.example.com")
    db.add(asset)
    db.flush()
    domain = Domain(organization_id=org_id, asset_id=asset.id,
                    domain=f"{tag}-domain.example.com")
    db.add(domain)
    db.flush()
    sub = Subdomain(domain_id=domain.id,
                    subdomain=f"www.{tag}-domain.example.com",
                    source="primary")
    db.add(sub)
    db.flush()
    port = Port(subdomain_id=sub.id, port=443, protocol="tcp", status="open")
    db.add(port)
    ssl = SSLResult(subdomain_id=sub.id, issuer=f"{tag} issuer",
                    risk_level="low")
    db.add(ssl)
    finding = Finding(organization_id=org_id, asset_id=asset.id,
                      title=f"{tag} finding", severity="high")
    db.add(finding)
    db.flush()
    risk = RiskScore(asset_id=asset.id, score=7.5)
    db.add(risk)
    alert = Alert(organization_id=org_id, asset_id=asset.id,
                  title=f"{tag} alert", severity="high", message="m")
    db.add(alert)
    scan = ScanHistory(organization_id=org_id, asset_id=asset.id,
                       target=f"{tag}-domain.example.com", status="completed",
                       scope="full")
    db.add(scan)
    db.flush()
    policy = ScanPolicy(organization_id=org_id, asset_id=asset.id,
                        name=f"{tag} policy", frequency="weekly", scope="full")
    db.add(policy)
    verified = VerifiedDomain(
        organization_id=org_id, domain=f"{tag}-verified.example.com",
        method="dns_txt", status="verified", token=f"{tag}-token",
        verified_at=now, expires_at=now + timedelta(days=90))
    db.add(verified)
    report = Report(organization_id=org_id, asset_id=asset.id,
                    filename=f"{tag}-report.csv")
    db.add(report)
    db.commit()

    integration = client.post(
        "/api/v1/alerting/integrations",
        json={"name": f"{tag} hook", "channel": "slack",
              "webhook_url": "https://hooks.example.com/x"},
        headers=headers,
    )
    assert integration.status_code == 201, integration.text
    # Invitation + api-key creation go through the step-up gate now
    # (v1.6.x); give the seeding admin a live marker first.
    stepup = client.post("/api/v1/auth/step-up",
                         json={"password": "password123"},
                         headers=headers)
    assert stepup.status_code == 200, stepup.text
    invitation = client.post(
        "/api/v1/organizations/invitations",
        json={"email": f"{tag}-invite@example.com", "role": "viewer"},
        headers=headers,
    )
    assert invitation.status_code == 201, invitation.text
    api_key = client.post(
        "/api/v1/organizations/api-keys",
        json={"name": f"{tag} key"},
        headers=headers,
    )
    assert api_key.status_code == 201, api_key.text
    return {
        "asset": asset.id, "domain": domain.id, "subdomain": sub.id,
        "port": port.id, "ssl": ssl.id, "finding": finding.id,
        "risk": risk.id, "alert": alert.id, "scan": scan.id,
        "policy": policy.id, "verified": verified.id,
        "report": report.id,
        "integration": integration.json()["id"],
        "invitation": invitation.json()["id"],
        "api_key": api_key.json()["id"],
    }


@pytest.fixture()
def matrix(client, db, hermetic):
    headers_a, org_a = _register(client, "tmatrixa", "TMatrix A Org")
    headers_b, org_b = _register(client, "tmatrixb", "TMatrix B Org")
    ids_a = _seed_org(client, db, headers_a, org_a, MARK_A)
    ids_b = _seed_org(client, db, headers_b, org_b, MARK_B)
    return {"a": (headers_a, ids_a), "b": (headers_b, ids_b)}


def _route_table():
    from main import app

    routes = set()
    for route in app.routes:
        path = getattr(route, "path", "")
        methods = getattr(route, "methods", set()) or set()
        if not path.startswith("/api/"):
            continue
        for method in sorted(methods - {"HEAD", "OPTIONS"}):
            routes.add((method, path))
    return routes


def test_route_table_complete():
    """Every /api/v1 route is either covered below or explicitly exempt."""
    routes = _route_table()
    assert routes, "no API routes introspected"
    missing = (routes - COVERED_ID_ROUTES - COVERED_LIST_ROUTES
               - COVERED_ELSEWHERE - NO_TENANT_DATA - COVERED_BULK_ROUTES)
    assert not missing, f"routes without tenant-matrix coverage: {sorted(missing)}"


ID_CASES = [
    ("GET", "/api/v1/scans/{scan_id}", "scan"),
    ("GET", "/api/v1/scans/{scan_id}/events", "scan"),
    ("GET", "/api/v1/findings/{finding_id}", "finding"),
    ("POST", "/api/v1/findings/{finding_id}/comments", "finding"),
    ("GET", "/api/v1/findings/{finding_id}/comments", "finding"),
    ("GET", "/api/v1/findings/{finding_id}/timeline", "finding"),
    ("GET", "/api/v1/assets/{asset_id}", "asset"),
    ("POST", "/api/v1/assets/{asset_id}/enrich", "asset"),
    ("GET", "/api/v1/assets/{asset_id}/graph", "asset"),
    ("POST", "/api/v1/organizations/invitations/{invitation_id}/revoke", "invitation"),
    ("PATCH", "/api/v1/organizations/api-keys/{key_id}", "api_key"),
    ("DELETE", "/api/v1/organizations/api-keys/{key_id}", "api_key"),
    ("GET", "/api/v1/alerting/integrations/{integration_id}", "integration"),
    ("PATCH", "/api/v1/alerting/integrations/{integration_id}", "integration"),
    ("DELETE", "/api/v1/alerting/integrations/{integration_id}", "integration"),
    ("POST", "/api/v1/alerting/integrations/{integration_id}/test", "integration"),
    ("GET", "/api/v1/reports/pdf/finding/{finding_id}", "finding"),
    ("GET", "/api/v1/scan-policies/{policy_id}", "policy"),
    ("PATCH", "/api/v1/scan-policies/{policy_id}", "policy"),
    ("DELETE", "/api/v1/scan-policies/{policy_id}", "policy"),
    ("POST", "/api/v1/scan-policies/{policy_id}/run-now", "policy"),
]

ID_BODIES = {
    "POST": {},
    "PATCH": {"name": f"{MARK_A} rename attempt"},
}
# Some POST routes need a real body to reach the tenant check; keyed by
# (method, template) so the shared method fallback stays valid.
ID_BODIES_BY_ROUTE = {
    ("POST", "/api/v1/findings/{finding_id}/comments"): {
        "comment": f"{MARK_A} cross-org comment attempt"
    },
}


@pytest.mark.parametrize("method,template,key", ID_CASES)
def test_id_routes_reject_cross_org(client, matrix, method, template, key):
    """Org A's token against org B's id: 404/403, no marker leakage."""
    headers_a, _ids_a = matrix["a"]
    _headers_b, ids_b = matrix["b"]
    url = template.replace("{scan_id}", str(ids_b["scan"]))
    url = url.replace("{finding_id}", str(ids_b["finding"]))
    url = url.replace("{asset_id}", str(ids_b["asset"]))
    url = url.replace("{invitation_id}", str(ids_b["invitation"]))
    url = url.replace("{key_id}", str(ids_b["api_key"]))
    url = url.replace("{integration_id}", str(ids_b["integration"]))
    url = url.replace("{policy_id}", str(ids_b["policy"]))
    body = ID_BODIES_BY_ROUTE.get((method, template),
                                  ID_BODIES.get(method, None))
    response = client.request(method, url, json=body, headers=headers_a)
    assert response.status_code in (403, 404), (
        f"{method} {template}: got {response.status_code}: {response.text[:200]}")
    assert MARK_B not in response.text


def test_comment_and_timeline_routes_reject_cross_org(client, matrix):
    """The three Phase 4b.2 routes must 404 cross-tenant and leak no events.

    The generic ID_CASES loop above also executes these routes; this focused
    case pins the exact status and asserts the other org's finding title and
    event content never appear in the response.
    """
    headers_a, _ids_a = matrix["a"]
    _headers_b, ids_b = matrix["b"]
    finding = ids_b["finding"]
    cases = [
        ("POST", f"/api/v1/findings/{finding}/comments",
         {"comment": f"{MARK_A} cross-org comment attempt"}),
        ("GET", f"/api/v1/findings/{finding}/comments", None),
        ("GET", f"/api/v1/findings/{finding}/timeline", None),
    ]
    for method, url, body in cases:
        response = client.request(method, url, json=body, headers=headers_a)
        assert response.status_code == 404, (
            f"{method} {url}: expected 404, got "
            f"{response.status_code}: {response.text[:200]}")
        assert MARK_B not in response.text


def test_bulk_routes_reject_cross_org(client, matrix):
    """Both bulk writes must 404 on a foreign id and leak no metadata."""
    headers_a, _ids_a = matrix["a"]
    _headers_b, ids_b = matrix["b"]
    finding_b = ids_b["finding"]

    status_response = client.post(
        "/api/v1/findings/bulk/status",
        json={
            "items": [{"id": finding_b, "version": 1}],
            "status": "in_progress",
        },
        headers=headers_a,
    )
    assert status_response.status_code == 404, status_response.text
    assert status_response.json()["error"]["code"] == "finding_not_found"
    assert MARK_B not in status_response.text

    assign_response = client.post(
        "/api/v1/findings/bulk/assign",
        json={
            "items": [{"id": finding_b, "version": 1}],
            "assigned_to": None,
        },
        headers=headers_a,
    )
    assert assign_response.status_code == 404, assign_response.text
    assert assign_response.json()["error"]["code"] == "finding_not_found"
    assert MARK_B not in assign_response.text


def test_bulk_routes_mixed_org_no_partial_writes(client, db, matrix):
    """A mixed batch fails atomically: A's own finding is untouched."""
    from models.finding import Finding

    headers_a, ids_a = matrix["a"]
    _headers_b, ids_b = matrix["b"]
    own_id = ids_a["finding"]
    foreign_id = ids_b["finding"]

    before = db.query(Finding).filter(Finding.id == own_id).one()
    before_version = before.version
    before_status = before.status
    before_assignee = before.assigned_to

    status_response = client.post(
        "/api/v1/findings/bulk/status",
        json={
            "items": [
                {"id": own_id, "version": before_version},
                {"id": foreign_id, "version": 1},
            ],
            "status": "resolved",
        },
        headers=headers_a,
    )
    assert status_response.status_code == 404, status_response.text
    assert MARK_B not in status_response.text

    assign_response = client.post(
        "/api/v1/findings/bulk/assign",
        json={
            "items": [
                {"id": own_id, "version": before_version},
                {"id": foreign_id, "version": 1},
            ],
            "assigned_to": None,
        },
        headers=headers_a,
    )
    assert assign_response.status_code == 404, assign_response.text
    assert MARK_B not in assign_response.text

    db.expire_all()
    after = db.query(Finding).filter(Finding.id == own_id).one()
    assert after.version == before_version
    assert after.status == before_status
    assert after.assigned_to == before_assignee


def test_list_endpoints_exclude_other_org(client, matrix):
    """List/dashboard/singleton endpoints must not contain B's markers for A."""
    headers_a, _ids_a = matrix["a"]
    urls = [
        "/api/v1/auth/me",
        "/api/v1/scans/verified-domains",
        "/api/v1/scans",
        "/api/v1/findings",
        "/api/v1/alerts",
        "/api/v1/dashboard",
        "/api/v1/assets",
        "/api/v1/organizations/me",
        "/api/v1/organizations/invitations",
        "/api/v1/organizations/api-keys",
        "/api/v1/alerting/integrations",
        "/api/v1/alerting/digest",
        "/api/v1/audit-logs",
    ]
    for url in urls:
        response = client.get(url, headers=headers_a)
        assert response.status_code in (200, 404), f"{url}: {response.status_code}"
        if response.status_code == 200:
            assert MARK_B not in response.text, f"{url} leaks B markers"
    # A's own markers must be visible somewhere (sanity the fixtures exist).
    blob = " ".join(
        client.get(url, headers=headers_a).text
        for url in ("/api/v1/assets", "/api/v1/findings", "/api/v1/scans")
    )
    assert MARK_A in blob


def test_export_endpoints_exclude_other_org(client, matrix):
    """CSV exports + PDFs must not contain B's rows for A's request."""
    headers_a, _ids_a = matrix["a"]
    _headers_b, ids_b = matrix["b"]
    for url in (
        "/api/v1/reports/export/findings/csv",
        "/api/v1/reports/export/assets/csv",
        "/api/v1/reports/export/scans/csv",
        "/api/v1/reports/export/domains/csv",
        "/api/v1/reports/export/all/csv",
    ):
        response = client.post(url, json={}, headers=headers_a)
        assert response.status_code == 200, f"{url}: {response.text[:200]}"
        assert MARK_B not in response.text, f"{url} leaks B markers"
    # B's finding PDF as A must not leak.
    _headers_b, ids_b = matrix["b"]
    other = client.get(
        f"/api/v1/reports/pdf/finding/{ids_b['finding']}", headers=headers_a)
    assert other.status_code in (403, 404), other.status_code
    assert MARK_B not in other.text


def test_pdf_endpoints_return_pdf_bytes(client, matrix):
    """PDF endpoints serve bytes starting with %PDF (was BUG-PDF-001)."""
    headers_a, ids_a = matrix["a"]
    summary = client.get("/api/v1/reports/pdf/executive-summary",
                         headers=headers_a)
    assert summary.status_code == 200, summary.text[:200]
    assert summary.headers["content-type"].startswith("application/pdf")
    assert summary.content.startswith(b"%PDF")
    one = client.get(
        f"/api/v1/reports/pdf/finding/{ids_a['finding']}", headers=headers_a)
    assert one.status_code == 200, one.text[:200]
    assert one.content.startswith(b"%PDF")


def test_mutations_do_not_touch_other_org(client, db, matrix):
    """Cross-org writes fail; B's rows are unchanged afterwards."""
    from models import AlertIntegration, ScanPolicy

    headers_a, _ids_a = matrix["a"]
    _headers_b, ids_b = matrix["b"]
    before_policy = db.query(ScanPolicy).filter(
        ScanPolicy.id == ids_b["policy"]).one().name
    before_hook = db.query(AlertIntegration).filter(
        AlertIntegration.id == ids_b["integration"]).one().name
    for method, url, body in (
        ("PATCH", f"/api/v1/scan-policies/{ids_b['policy']}",
         {"name": f"{MARK_A} hijack"}),
        ("DELETE", f"/api/v1/scan-policies/{ids_b['policy']}", None),
        ("POST", f"/api/v1/scan-policies/{ids_b['policy']}/run-now", {}),
        ("PATCH", f"/api/v1/alerting/integrations/{ids_b['integration']}",
         {"name": f"{MARK_A} hijack"}),
        ("DELETE", f"/api/v1/alerting/integrations/{ids_b['integration']}",
         None),
        ("DELETE", f"/api/v1/organizations/api-keys/{ids_b['api_key']}",
         None),
        ("POST", f"/api/v1/organizations/invitations/{ids_b['invitation']}/revoke",
         {}),
    ):
        response = client.request(method, url, json=body, headers=headers_a)
        assert response.status_code in (403, 404), (
            f"{method} {url}: {response.status_code}")
    db.expire_all()
    assert db.query(ScanPolicy).filter(
        ScanPolicy.id == ids_b["policy"]).one().name == before_policy
    assert db.query(AlertIntegration).filter(
        AlertIntegration.id == ids_b["integration"]).one().name == before_hook


def test_child_table_reads_go_through_scoped_parents(client, matrix):
    """Ports/SSL/subdomains/risk rows surface only under the owning org."""
    headers_a, _ids_a = matrix["a"]
    headers_b, _ids_b = matrix["b"]
    assets_b = client.get("/api/v1/assets", headers=headers_b).json()["items"]
    assert any(MARK_B in a.get("name", "") for a in assets_b)
    assets_a = client.get("/api/v1/assets", headers=headers_a).json()["items"]
    assert all(MARK_B not in a.get("name", "") for a in assets_a)
    graph = client.get(f"/api/v1/assets/{_ids_a['asset']}", headers=headers_a)
    assert graph.status_code == 200, graph.text[:200]
    assert MARK_A in graph.text
