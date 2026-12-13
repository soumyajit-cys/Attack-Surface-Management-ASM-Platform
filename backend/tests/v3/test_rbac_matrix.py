"""G2 RBAC matrix: roles x routes, generated from permission deps (tests only).

The required permissions for every route are extracted from the actual
``require_permissions_dep`` closures on ``app.routes`` so the matrix cannot
drift from the code: ``test_required_permissions_match_expectations`` fails
if any route's deps change without updating EXPECTED. Behavior tests then
assert viewer/analyst/admin outcomes equal ``ROLE_PERMISSIONS`` predictions,
plus the full API-key auth matrix (scopes, expiry, revocation, prefix).
All network mocked; no real targets touched.
"""

import pytest

from app.core.permissions import (
    Permission,
    ROLE_PERMISSIONS,
    effective_permissions,
)


def _required_permissions(route):
    """Extract Permission set from require_permissions_dep closures."""
    found = set()
    stack = list(getattr(route.dependant, "dependencies", []) or [])
    seen = set()
    while stack:
        dep = stack.pop()
        if id(dep) in seen:
            continue
        seen.add(id(dep))
        call = getattr(dep, "call", None)
        qualname = getattr(call, "__qualname__", "") or ""
        if (getattr(call, "__name__", "") == "dependency"
                and "require_permissions_dep" in qualname):
            freevars = getattr(call, "__code__", None)
            closure = getattr(call, "__closure__", None) or ()
            if freevars:
                for var, cell in zip(freevars.co_freevars, closure):
                    if var == "needed":
                        found.update(cell.cell_contents)
        sub = getattr(dep, "dependant", None)
        if sub is not None:
            stack.extend(getattr(sub, "dependencies", []) or [])
    return frozenset(found)


def _route_table():
    from main import app

    table = {}
    for route in app.routes:
        path = getattr(route, "path", "")
        methods = getattr(route, "methods", set()) or set()
        if not path.startswith("/api/"):
            continue
        needed = _required_permissions(route)
        for method in sorted(methods - {"HEAD", "OPTIONS"}):
            table[(method, path)] = needed
    return table


# Expected required permissions per route, mirroring the *_DEP aliases.
# test_required_permissions_match_expectations enforces this against the code.
EXPECTED = {
    ("POST", "/api/v1/auth/register"): frozenset(),
    ("POST", "/api/v1/auth/login"): frozenset(),
    ("POST", "/api/v1/auth/refresh"): frozenset(),
    ("POST", "/api/v1/auth/logout"): frozenset(),
    ("POST", "/api/v1/auth/forgot-password"): frozenset(),
    ("POST", "/api/v1/auth/reset-password"): frozenset(),
    ("GET", "/api/v1/auth/me"): frozenset(),
    ("POST", "/api/v1/scans"): frozenset({Permission.SCAN_CREATE}),
    ("POST", "/api/v1/scans/verify-ownership"): frozenset({Permission.SCAN_CREATE}),
    ("GET", "/api/v1/scans/verify-ownership/check"): frozenset({Permission.SCAN_CREATE}),
    ("GET", "/api/v1/scans/verified-domains"): frozenset({Permission.SCAN_READ}),
    ("GET", "/api/v1/scans"): frozenset({Permission.SCAN_READ}),
    ("GET", "/api/v1/scans/{scan_id}"): frozenset({Permission.SCAN_READ}),
    ("GET", "/api/v1/scans/{scan_id}/events"): frozenset({Permission.SCAN_READ}),
    ("POST", "/api/v1/scans/{scan_id}/ws-ticket"): frozenset({Permission.SCAN_READ}),
    ("GET", "/api/v1/findings"): frozenset({Permission.FINDING_READ}),
    ("GET", "/api/v1/findings/{finding_id}"): frozenset({Permission.FINDING_READ}),
    ("PATCH", "/api/v1/findings/{finding_id}"): frozenset({Permission.FINDING_READ}),
    # Bulk assign is fully dependency-declared; bulk status keeps the target's
    # permission inline (triage vs accept_risk), like the single PATCH. The
    # behaviour is pinned by test_bulk_status_inline_permissions below.
    ("POST", "/api/v1/findings/bulk/status"): frozenset({Permission.FINDING_READ}),
    ("POST", "/api/v1/findings/bulk/assign"): frozenset(
        {Permission.FINDING_READ, Permission.FINDING_ASSIGN}
    ),
    # Dependency-level only: the handler additionally enforces FINDING_TRIAGE
    # inline (after the tenant lookup, so cross-tenant callers still get 404).
    # Dependency introspection cannot see it; the behaviour is pinned by
    # test_comment_write_requires_triage_inline below.
    ("POST", "/api/v1/findings/{finding_id}/comments"): frozenset({Permission.FINDING_READ}),
    ("GET", "/api/v1/findings/{finding_id}/comments"): frozenset({Permission.FINDING_READ}),
    ("GET", "/api/v1/findings/{finding_id}/timeline"): frozenset({Permission.FINDING_READ}),
    ("GET", "/api/v1/alerts"): frozenset({Permission.FINDING_READ}),
    ("GET", "/api/v1/dashboard"): frozenset({Permission.FINDING_READ}),
    ("GET", "/api/v1/assets"): frozenset({Permission.FINDING_READ}),
    ("GET", "/api/v1/assets/{asset_id}"): frozenset({Permission.FINDING_READ}),
    ("POST", "/api/v1/assets/{asset_id}/enrich"): frozenset({Permission.SCAN_CREATE}),
    ("GET", "/api/v1/assets/{asset_id}/graph"): frozenset({Permission.FINDING_READ}),
    ("POST", "/api/v1/organizations"): frozenset({Permission.ORG_MANAGE}),
    ("GET", "/api/v1/organizations/me"): frozenset(),
    ("POST", "/api/v1/organizations/invitations"): frozenset({Permission.ORG_MANAGE}),
    ("GET", "/api/v1/organizations/invitations"): frozenset({Permission.ORG_MANAGE}),
    ("POST", "/api/v1/organizations/invitations/{token}/accept"): frozenset(),
    ("POST", "/api/v1/organizations/invitations/{invitation_id}/revoke"): frozenset({Permission.ORG_MANAGE}),
    ("POST", "/api/v1/organizations/api-keys"): frozenset({Permission.ORG_MANAGE}),
    ("GET", "/api/v1/organizations/api-keys"): frozenset({Permission.ORG_MANAGE}),
    ("PATCH", "/api/v1/organizations/api-keys/{key_id}"): frozenset({Permission.ORG_MANAGE}),
    ("DELETE", "/api/v1/organizations/api-keys/{key_id}"): frozenset({Permission.ORG_MANAGE}),
    ("POST", "/api/v1/alerting/integrations"): frozenset({Permission.ALERT_MANAGE}),
    ("GET", "/api/v1/alerting/integrations"): frozenset({Permission.ALERT_MANAGE}),
    ("GET", "/api/v1/alerting/integrations/{integration_id}"): frozenset({Permission.ALERT_MANAGE}),
    ("PATCH", "/api/v1/alerting/integrations/{integration_id}"): frozenset({Permission.ALERT_MANAGE}),
    ("DELETE", "/api/v1/alerting/integrations/{integration_id}"): frozenset({Permission.ALERT_MANAGE}),
    ("POST", "/api/v1/alerting/integrations/{integration_id}/test"): frozenset({Permission.ALERT_MANAGE}),
    ("POST", "/api/v1/alerting/digest"): frozenset({Permission.ALERT_MANAGE}),
    ("GET", "/api/v1/alerting/digest"): frozenset({Permission.ALERT_MANAGE}),
    ("PATCH", "/api/v1/alerting/digest"): frozenset({Permission.ALERT_MANAGE}),
    ("DELETE", "/api/v1/alerting/digest"): frozenset({Permission.ALERT_MANAGE}),
    ("POST", "/api/v1/alerting/digest/test"): frozenset({Permission.ALERT_MANAGE}),
    ("POST", "/api/v1/reports/export/findings/csv"): frozenset({Permission.REPORT_EXPORT}),
    ("POST", "/api/v1/reports/export/assets/csv"): frozenset({Permission.REPORT_EXPORT}),
    ("POST", "/api/v1/reports/export/scans/csv"): frozenset({Permission.REPORT_EXPORT}),
    ("POST", "/api/v1/reports/export/domains/csv"): frozenset({Permission.REPORT_EXPORT}),
    ("POST", "/api/v1/reports/export/all/csv"): frozenset({Permission.REPORT_EXPORT}),
    ("GET", "/api/v1/reports/pdf/executive-summary"): frozenset({Permission.REPORT_EXPORT}),
    ("GET", "/api/v1/reports/pdf/finding/{finding_id}"): frozenset({Permission.REPORT_EXPORT}),
    ("POST", "/api/v1/scan-policies"): frozenset({Permission.POLICY_MANAGE}),
    ("GET", "/api/v1/scan-policies"): frozenset({Permission.SCAN_READ}),
    ("GET", "/api/v1/scan-policies/{policy_id}"): frozenset({Permission.SCAN_READ}),
    ("PATCH", "/api/v1/scan-policies/{policy_id}"): frozenset({Permission.POLICY_MANAGE}),
    ("DELETE", "/api/v1/scan-policies/{policy_id}"): frozenset({Permission.POLICY_MANAGE}),
    ("POST", "/api/v1/scan-policies/{policy_id}/run-now"): frozenset({Permission.POLICY_MANAGE}),
    ("POST", "/api/v1/auth/admin/unlock-account"): frozenset({Permission.ORG_MANAGE}),
    ("POST", "/api/v1/auth/change-password"): frozenset(),
    ("POST", "/api/v1/auth/2fa/enroll"): frozenset(),
    ("POST", "/api/v1/auth/2fa/confirm"): frozenset(),
    ("POST", "/api/v1/auth/2fa/disable"): frozenset(),
    ("POST", "/api/v1/auth/step-up"): frozenset(),
    ("POST", "/api/v1/auth/2fa/regenerate-codes"): frozenset(),
    ("POST", "/api/v1/auth/login/2fa"): frozenset(),
    ("POST", "/api/v1/organizations/2fa-requirement"): frozenset({Permission.ORG_MANAGE}),
    ("POST", "/api/v1/auth/admin/reset-2fa"): frozenset({Permission.ORG_MANAGE}),
    ("GET", "/api/v1/audit-logs"): frozenset({Permission.ORG_MANAGE}),
    ("GET", "/api/v1/enrichment/providers"): frozenset({Permission.ENRICHMENT_MANAGE}),
    ("PUT", "/api/v1/enrichment/providers/{name}"): frozenset({Permission.ENRICHMENT_MANAGE}),
    ("DELETE", "/api/v1/enrichment/providers/{name}"): frozenset({Permission.ENRICHMENT_MANAGE}),
    # Phase 4b.5 Slice 2 SLA policies: reads use FINDING_READ, writes ORG_MANAGE.
    ("GET", "/api/v1/organizations/sla-policies"): frozenset({Permission.FINDING_READ}),
    ("POST", "/api/v1/organizations/sla-policies"): frozenset({Permission.ORG_MANAGE}),
    ("GET", "/api/v1/organizations/sla-policies/{policy_id}"): frozenset({Permission.FINDING_READ}),
    ("PATCH", "/api/v1/organizations/sla-policies/{policy_id}"): frozenset({Permission.ORG_MANAGE}),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/archive"): frozenset({Permission.ORG_MANAGE}),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/deactivate"): frozenset({Permission.ORG_MANAGE}),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/activate"): frozenset({Permission.ORG_MANAGE}),
    ("GET", "/api/v1/organizations/sla-policies/{policy_id}/versions"): frozenset({Permission.FINDING_READ}),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/versions"): frozenset({Permission.ORG_MANAGE}),
    ("GET", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}"): frozenset({Permission.FINDING_READ}),
    ("PATCH", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}"): frozenset({Permission.ORG_MANAGE}),
    ("PUT", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/rules"): frozenset({Permission.ORG_MANAGE}),
    ("DELETE", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/rules/{rule_id}"): frozenset({Permission.ORG_MANAGE}),
    ("PUT", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/rules:reorder"): frozenset({Permission.ORG_MANAGE}),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/publish"): frozenset({Permission.ORG_MANAGE}),
    # Phase 4b.5 Slice 4: default pointer and asset assignment are org-managed.
    ("PUT", "/api/v1/organizations/sla-default-policy"): frozenset({Permission.ORG_MANAGE}),
    ("PUT", "/api/v1/assets/{asset_id}/sla-policy"): frozenset({Permission.ORG_MANAGE}),
    ("DELETE", "/api/v1/assets/{asset_id}/sla-policy"): frozenset({Permission.ORG_MANAGE}),
    # Phase 4b.5 Slice 6: request/status recalculation runs.
    ("POST", "/api/v1/organizations/sla-recalculations"): frozenset({Permission.ORG_MANAGE}),
    ("GET", "/api/v1/organizations/sla-recalculations/{run_id}"): frozenset({Permission.FINDING_READ}),
}


# ── step-up decision matrix ─────────────────────────────────────────────────
# Every non-GET route whose required permissions include ORG_MANAGE must
# carry a require_step_up_dep closure OR be recorded here as an explicit
# exemption with its justification, so a NEW sensitive route cannot be
# added silently without a step-up decision.
_STEPUP_EXEMPT = {
    # Creating a NEW organization is the onboarding path: the caller
    # moves out of their current org; there is nothing sensitive yet.
    ("POST", "/api/v1/organizations"),
    # The owner scoped step-up to key creation; scope/deletion edits
    # operate on an existing key that was itself step-up created.
    ("PATCH", "/api/v1/organizations/api-keys/{key_id}"),
    ("DELETE", "/api/v1/organizations/api-keys/{key_id}"),
}

EXPECTED_STEPUP = {
    ("POST", "/api/v1/auth/admin/unlock-account"),
    ("POST", "/api/v1/auth/admin/reset-2fa"),
    ("POST", "/api/v1/organizations/2fa-requirement"),
    ("POST", "/api/v1/organizations/invitations"),
    ("POST", "/api/v1/organizations/invitations/{invitation_id}/revoke"),
    ("POST", "/api/v1/organizations/api-keys"),
    # Phase 4b.5 Slice 2: every SLA policy write requires step-up.
    ("POST", "/api/v1/organizations/sla-policies"),
    ("PATCH", "/api/v1/organizations/sla-policies/{policy_id}"),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/archive"),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/deactivate"),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/activate"),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/versions"),
    ("PATCH", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}"),
    ("PUT", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/rules"),
    ("DELETE", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/rules/{rule_id}"),
    ("PUT", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/rules:reorder"),
    ("POST", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}/publish"),
    # Phase 4b.5 Slice 4: default change and both assignment writes need step-up.
    ("PUT", "/api/v1/organizations/sla-default-policy"),
    ("PUT", "/api/v1/assets/{asset_id}/sla-policy"),
    ("DELETE", "/api/v1/assets/{asset_id}/sla-policy"),
    # Phase 4b.5 Slice 6: starting a recalculation is a sensitive admin write.
    ("POST", "/api/v1/organizations/sla-recalculations"),
}


def _stepup_protected_routes():
    """Introspect app Routes for require_step_up_dep closures.

    Mirrors _required_permissions: walks dependant dependency trees and
    matches the closure factory qualname.
    """
    from main import app

    protected = set()
    for route in app.routes:
        path = getattr(route, "path", "")
        methods = getattr(route, "methods", set()) or set()
        if not path.startswith("/api/"):
            continue
        stack = list(getattr(route.dependant, "dependencies", []) or [])
        seen = set()
        found = False
        while stack:
            dep = stack.pop()
            if id(dep) in seen:
                continue
            seen.add(id(dep))
            call = getattr(dep, "call", None)
            qualname = getattr(call, "__qualname__", "") or ""
            if ("require_step_up_dep" in qualname
                    and getattr(call, "__name__", "") == "dependency"):
                found = True
            sub = getattr(dep, "dependant", None)
            if sub is not None:
                stack.extend(getattr(sub, "dependencies", []) or [])
        if found:
            for method in sorted(methods - {"HEAD", "OPTIONS"}):
                protected.add((method, path))
    return protected


def test_stepup_matrix():
    """Sensitive routes need a step-up decision (protected or exempt)."""
    protected = _stepup_protected_routes()
    assert protected == EXPECTED_STEPUP, (
        f"step-up drift: got {sorted(protected)}")

    table = _route_table()
    offenders = sorted(
        (m, p) for (m, p), needed in table.items()
        if m != "GET" and Permission.ORG_MANAGE in needed
        and (m, p) not in EXPECTED_STEPUP
        and (m, p) not in _STEPUP_EXEMPT)
    assert not offenders, (
        "ORG_MANAGE write routes without a step-up decision "
        f"(add require_step_up_dep() or justify an exemption): {offenders}")


def test_required_permissions_match_expectations():
    """The EXPECTED map below must equal the code's actual dep closures."""
    table = _route_table()
    assert table, "no routes introspected"
    missing = set(table) - set(EXPECTED)
    assert not missing, f"routes without EXPECTED entry: {sorted(missing)}"
    extra = set(EXPECTED) - set(table)
    assert not extra, f"stale EXPECTED entries: {sorted(extra)}"
    mismatched = {
        key: (sorted(table[key]), sorted(EXPECTED[key]))
        for key in table if table[key] != EXPECTED[key]
    }
    assert not mismatched, f"dep drift: {mismatched}"


def _public_dns(monkeypatch, ip="93.184.216.34"):
    import socket as stdlib_socket

    real_getaddrinfo = stdlib_socket.getaddrinfo

    def fake_getaddrinfo(host, *a, **k):
        if host in ("localhost", "127.0.0.1", "::1"):
            return real_getaddrinfo(host, *a, **k)
        return [(stdlib_socket.AF_INET, 1, 6, "", (ip, 443))]

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)


@pytest.fixture()
def rbac(client, db, monkeypatch, org_factory):
    """One org with viewer/analyst/admin users plus minimal rows."""
    _public_dns(monkeypatch)
    from models import (
        AlertIntegration,
        Asset,
        Finding,
        ScanHistory,
        ScanPolicy,
        SlaPolicy,
        SlaPolicyVersion,
    )

    org, _admin = org_factory("RBAC Org", "rbacadmin", "rbacadmin@example.com")
    db.expire_all()

    def login(username, password="password123"):
        response = client.post(
            "/api/v1/auth/login",
            json={"username": username, "password": password},
        )
        assert response.status_code == 200, response.text
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    # org_factory creates the admin; add viewer + analyst via register-then-fix.
    for username, role in (("rbacviewer", "viewer"), ("rbacanalyst", "analyst")):
        reg = client.post(
            "/api/v1/auth/register",
            json={"username": username,
                  "email": f"{username}@example.com",
                  "password": "password123",
                  "organization": f"RBAC Tmp {username}"},
        )
        assert reg.status_code == 201, reg.text
        from models.user import User

        user = db.query(User).filter(User.username == username).one()
        user.organization_id = org.id
        user.role = role
        db.commit()
    headers = {role: login(f"rbac{role if role != 'admin' else 'admin'}")
               for role in ("viewer", "analyst", "admin")}
    # NOTE: admin username is rbacadmin (created by org_factory).
    headers["admin"] = login("rbacadmin")
    # Sensitive org-write routes now require a fresh step-up; give the
    # admin a live marker so behavior tests exercise the WRITE, not the
    # gate (the gate itself is covered by tests/v3/test_stepup.py).
    stepup = client.post("/api/v1/auth/step-up",
                         json={"password": "password123"},
                         headers=headers["admin"])
    assert stepup.status_code == 200, stepup.text

    asset = Asset(organization_id=org.id, name="rbac.example.com")
    db.add(asset)
    db.flush()
    finding = Finding(organization_id=org.id, asset_id=asset.id,
                      title="RBAC finding", severity="low")
    db.add(finding)
    scan = ScanHistory(organization_id=org.id, asset_id=asset.id,
                       target="rbac.example.com", status="completed",
                       scope="full")
    db.add(scan)
    policy = ScanPolicy(organization_id=org.id, asset_id=asset.id,
                        name="RBAC policy", frequency="weekly", scope="full")
    db.add(policy)
    hook = AlertIntegration(
        organization_id=org.id, name="RBAC hook", channel="slack",
        webhook_url="https://hooks.example.com/x", min_severity="low",
        is_active=True)
    from models import AlertChannel, AlertSeverity

    hook.channel = AlertChannel.SLACK
    hook.min_severity = AlertSeverity.LOW
    db.add(hook)

    sla_policy = SlaPolicy(organization_id=org.id, name="RBAC SLA policy")
    db.add(sla_policy)
    db.flush()
    sla_version = SlaPolicyVersion(
        policy_id=sla_policy.id, version_number=1, status="draft",
        edit_version=1)
    db.add(sla_version)
    db.commit()
    return {"headers": headers, "org_id": org.id,
            "ids": {"asset": asset.id, "finding": finding.id,
                    "scan": scan.id, "policy": policy.id,
                    "integration": hook.id,
                    "sla_policy": sla_policy.id,
                    "sla_version": sla_version.id}}


READ_CASES = [
    ("GET", "/api/v1/auth/me", None),
    ("GET", "/api/v1/scans/verified-domains", None),
    ("GET", "/api/v1/scans", None),
    ("GET", "/api/v1/findings", None),
    ("GET", "/api/v1/alerts", None),
    ("GET", "/api/v1/dashboard", None),
    ("GET", "/api/v1/assets", None),
    ("GET", "/api/v1/organizations/me", None),
    ("GET", "/api/v1/organizations/invitations", None),
    ("GET", "/api/v1/organizations/api-keys", None),
    ("GET", "/api/v1/alerting/integrations", None),
    ("GET", "/api/v1/scan-policies", None),
    ("GET", "/api/v1/organizations/sla-policies", None),
    ("GET", "/api/v1/audit-logs", None),
    ("GET", "/api/v1/scans/{scan_id}", "scan"),
    ("GET", "/api/v1/scans/{scan_id}/events", "scan"),
    ("GET", "/api/v1/findings/{finding_id}", "finding"),
    ("GET", "/api/v1/findings/{finding_id}/comments", "finding"),
    ("GET", "/api/v1/findings/{finding_id}/timeline", "finding"),
    ("GET", "/api/v1/assets/{asset_id}", "asset"),
    ("GET", "/api/v1/scan-policies/{policy_id}", "policy"),
    ("GET", "/api/v1/organizations/sla-policies/{policy_id}", "sla_policy"),
    ("GET", "/api/v1/organizations/sla-policies/{policy_id}/versions", "sla_policy"),
    ("GET", "/api/v1/organizations/sla-policies/{policy_id}/versions/{version_id}", "sla_version"),
    ("GET", "/api/v1/alerting/integrations/{integration_id}", "integration"),
    ("GET", "/api/v1/assets/{asset_id}/graph", "asset"),
]


@pytest.mark.parametrize("method,template,key", READ_CASES)
def test_role_matrix_reads(client, rbac, method, template, key):
    """Viewer/analyst/admin outcomes must equal ROLE_PERMISSIONS predictions."""
    needed = EXPECTED[(method, template)]
    url = template
    if key:
        url = url.replace("{scan_id}", str(rbac["ids"]["scan"]))
        url = url.replace("{finding_id}", str(rbac["ids"]["finding"]))
        url = url.replace("{asset_id}", str(rbac["ids"]["asset"]))
        if "/sla-policies/" in url:
            url = url.replace("{policy_id}", str(rbac["ids"]["sla_policy"]))
            url = url.replace("{version_id}", str(rbac["ids"]["sla_version"]))
        else:
            url = url.replace("{policy_id}", str(rbac["ids"]["policy"]))
        url = url.replace("{integration_id}", str(rbac["ids"]["integration"]))
    for role in ("viewer", "analyst", "admin"):
        response = client.request(method, url, headers=rbac["headers"][role])
        allowed = needed <= ROLE_PERMISSIONS[role]
        if allowed:
            assert response.status_code != 403, (
                f"{role} {method} {template}: unexpected 403: "
                f"{response.text[:200]}")
        else:
            assert response.status_code == 403, (
                f"{role} {method} {template}: expected 403, got "
                f"{response.status_code}")


def test_comment_write_requires_triage_inline(client, rbac):
    """POST comments enforces FINDING_TRIAGE inline, not via a dep closure.

    Viewer has FINDING_READ (so reads and the tenant-scoped finding lookup
    succeed) but lacks FINDING_TRIAGE, so the write must be 403. Analyst and
    admin have FINDING_TRIAGE and must reach the handler (201).
    """
    finding_id = rbac["ids"]["finding"]
    comment_url = f"/api/v1/findings/{finding_id}/comments"
    timeline_url = f"/api/v1/findings/{finding_id}/timeline"
    headers = rbac["headers"]

    # Viewer can read comments + timeline (FINDING_READ) ...
    assert client.get(comment_url, headers=headers["viewer"]).status_code == 200
    assert client.get(timeline_url, headers=headers["viewer"]).status_code == 200
    # ... but cannot write a comment (inline FINDING_TRIAGE).
    denied = client.post(comment_url, json={"comment": "viewer attempt"},
                         headers=headers["viewer"])
    assert denied.status_code == 403, denied.text

    for role in ("analyst", "admin"):
        created = client.post(comment_url, json={"comment": f"{role} comment"},
                              headers=headers[role])
        assert created.status_code == 201, created.text
        assert created.json()["event_type"] == "comment"


def test_bulk_status_inline_permissions(client, db, rbac):
    """Bulk status keeps FINDING_TRIAGE/FINDING_ACCEPT_RISK inline.

    The dependency only requires FINDING_READ, so a viewer reaches the
    handler and must still be denied by the target-dependent check; analyst
    may triage but not accept risk; admin may accept risk.
    """
    from models.finding import Finding

    finding_id = rbac["ids"]["finding"]
    url = "/api/v1/findings/bulk/status"
    headers = rbac["headers"]

    def version():
        db.expire_all()
        return (
            db.query(Finding)
            .filter(Finding.id == finding_id)
            .one()
            .version
        )

    denied = client.post(
        url,
        json={
            "items": [{"id": finding_id, "version": version()}],
            "status": "in_progress",
        },
        headers=headers["viewer"],
    )
    assert denied.status_code == 403, denied.text

    allowed = client.post(
        url,
        json={
            "items": [{"id": finding_id, "version": version()}],
            "status": "in_progress",
        },
        headers=headers["analyst"],
    )
    assert allowed.status_code == 200, allowed.text

    denied_risk = client.post(
        url,
        json={
            "items": [{"id": finding_id, "version": version()}],
            "status": "accepted_risk",
            "justification": "analyst attempt",
        },
        headers=headers["analyst"],
    )
    assert denied_risk.status_code == 403, denied_risk.text

    accepted = client.post(
        url,
        json={
            "items": [{"id": finding_id, "version": version()}],
            "status": "accepted_risk",
            "justification": "admin accepted",
        },
        headers=headers["admin"],
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["items"][0]["status"] == "accepted_risk"


def test_bulk_assign_permissions(client, db, rbac):
    """Both assign and unassign require FINDING_ASSIGN at the dependency."""
    from models.finding import Finding
    from models.user import User

    finding_id = rbac["ids"]["finding"]
    admin_id = (
        db.query(User).filter(User.username == "rbacadmin").one().id
    )
    url = "/api/v1/findings/bulk/assign"
    headers = rbac["headers"]

    def version():
        db.expire_all()
        return (
            db.query(Finding)
            .filter(Finding.id == finding_id)
            .one()
            .version
        )

    for role in ("viewer", "analyst"):
        denied = client.post(
            url,
            json={
                "items": [{"id": finding_id, "version": version()}],
                "assigned_to": admin_id,
            },
            headers=headers[role],
        )
        assert denied.status_code == 403, f"{role}: {denied.text}"

    assigned = client.post(
        url,
        json={
            "items": [{"id": finding_id, "version": version()}],
            "assigned_to": admin_id,
        },
        headers=headers["admin"],
    )
    assert assigned.status_code == 200, assigned.text
    assert assigned.json()["items"][0]["assigned_to"] == admin_id

    unassigned = client.post(
        url,
        json={
            "items": [{"id": finding_id, "version": version()}],
            "assigned_to": None,
        },
        headers=headers["admin"],
    )
    assert unassigned.status_code == 200, unassigned.text
    assert unassigned.json()["items"][0]["assigned_to"] is None


def test_role_matrix_writes(client, db, rbac, monkeypatch):
    """Write routes: viewer 403 everywhere; analyst only where granted."""
    from tasks import discovery_tasks as dt

    monkeypatch.setattr(dt.run_discovery, "delay", lambda *a, **k: None)
    headers = rbac["headers"]
    # Viewer is denied on every write route.
    denied = [
        ("POST", "/api/v1/organizations/invitations",
         {"email": "x@example.com", "role": "viewer"}),
        ("POST", "/api/v1/auth/admin/unlock-account",
         {"username": "x"}),
        ("POST", "/api/v1/organizations/api-keys", {"name": "k"}),
        ("POST", "/api/v1/alerting/integrations",
         {"name": "h", "channel": "slack",
          "webhook_url": "https://hooks.example.com/x"}),
        ("POST", "/api/v1/scan-policies",
         {"name": "p", "asset_id": rbac["ids"]["asset"]}),
        ("POST", "/api/v1/reports/export/findings/csv", {}),
    ]
    for method, url, body in denied:
        response = client.request(method, url, json=body,
                                  headers=headers["viewer"])
        assert response.status_code == 403, f"viewer {method} {url}"
    # Analyst: policy manage yes, alert manage no, report export yes.
    response = client.post(
        "/api/v1/scan-policies",
        json={"name": "analyst policy", "asset_id": rbac["ids"]["asset"]},
        headers=headers["analyst"])
    assert response.status_code == 201, response.text
    response = client.post(
        "/api/v1/alerting/integrations",
        json={"name": "h", "channel": "slack",
              "webhook_url": "https://hooks.example.com/x"},
        headers=headers["analyst"])
    assert response.status_code == 403
    response = client.post(
        "/api/v1/reports/export/findings/csv", json={},
        headers=headers["analyst"])
    assert response.status_code == 200, response.text[:200]
    # Admin: full access (integration create exercises webhook validation).
    response = client.post(
        "/api/v1/alerting/integrations",
        json={"name": "admin hook", "channel": "slack",
              "webhook_url": "https://hooks.example.com/x"},
        headers=headers["admin"])
    assert response.status_code == 201, response.text


def _make_key(client, headers, scopes="read", name="k"):
    created = client.post(
        "/api/v1/organizations/api-keys", json={"name": name, "scopes": scopes},
        headers=headers)
    assert created.status_code == 201, created.text
    body = created.json()
    assert "key" in body and body["key"].startswith("sk_")
    return body["id"], body["key"]


def test_api_key_scope_matrix(client, rbac):
    """Read key reads, cannot write; admin key can; effective = role ∩ scope."""
    headers = rbac["headers"]
    _read_id, read_key = _make_key(client, headers["admin"], scopes="read")
    _admin_id, admin_key = _make_key(client, headers["admin"], scopes="admin",
                                     name="k2")
    read_h = {"X-API-Key": read_key}
    assert client.get("/api/v1/assets", headers=read_h).status_code == 200
    denied = client.post(
        "/api/v1/alerting/integrations",
        json={"name": "h", "channel": "slack",
              "webhook_url": "https://hooks.example.com/x"}, headers=read_h)
    assert denied.status_code == 403
    admin_h = {"X-API-Key": admin_key}
    created = client.post(
        "/api/v1/alerting/integrations",
        json={"name": "key hook", "channel": "slack",
              "webhook_url": "https://hooks.example.com/x"}, headers=admin_h)
    assert created.status_code == 201, created.text


def test_api_key_rejections_and_last_used(client, db, rbac):
    """Expired, inactive, malformed keys rejected; last_used_at stamped."""
    from datetime import datetime, timedelta, timezone

    from models.organization import APIKey

    headers = rbac["headers"]
    key_id, key = _make_key(client, headers["admin"], name="k3")
    row = db.query(APIKey).filter(APIKey.id == key_id).one()
    assert row.last_used_at is None
    assert client.get("/api/v1/assets",
                      headers={"X-API-Key": key}).status_code == 200
    db.expire_all()
    assert db.query(APIKey).filter(APIKey.id == key_id).one().last_used_at is not None

    # Expired.
    row = db.query(APIKey).filter(APIKey.id == key_id).one()
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()
    assert client.get("/api/v1/assets",
                      headers={"X-API-Key": key}).status_code == 401
    row.expires_at = None
    row.is_active = False
    db.commit()
    assert client.get("/api/v1/assets",
                      headers={"X-API-Key": key}).status_code == 401
    row.is_active = True
    db.commit()
    # Wrong prefix / no separator / empty.
    assert client.get("/api/v1/assets",
                      headers={"X-API-Key": "xx" + key[2:]}).status_code == 401
    assert client.get("/api/v1/assets",
                      headers={"X-API-Key": "noseparator"}).status_code == 401
    assert client.get("/api/v1/assets",
                      headers={"X-API-Key": ""}).status_code == 401


def test_effective_permissions_unit():
    """role ∩ scope semantics incl. unknown roles/scopes."""
    assert effective_permissions("admin") == ROLE_PERMISSIONS["admin"]
    assert effective_permissions("viewer", "admin") == ROLE_PERMISSIONS["viewer"]
    assert effective_permissions("nobody") == frozenset()
    assert effective_permissions("admin", "bogus") == frozenset()
    assert (effective_permissions("analyst", "read,write")
            == ROLE_PERMISSIONS["analyst"] & ROLE_PERMISSIONS["analyst"])
