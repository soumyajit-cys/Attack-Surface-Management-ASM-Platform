"""Phase 4b.3 tests: bulk finding status and assignment operations.

Covers the functional contract, permissions, tenant isolation, optimistic
locking, all-or-nothing rollback, audit events, concurrent real-session
batches, and the single-PATCH unassignment authorization fix.
"""

from __future__ import annotations

import asyncio
import threading

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from config import settings

STATUS_URL = "/api/v1/findings/bulk/status"
ASSIGN_URL = "/api/v1/findings/bulk/assign"


# ── fixtures / helpers ──────────────────────────────────────────────────────


def _make_finding(
    db,
    organization_id: int,
    key: str,
    *,
    status: str = "open",
    version: int = 1,
    assigned_to: int | None = None,
    title: str | None = None,
):
    from models.asset import Asset
    from models.finding import Finding

    asset = Asset(organization_id=organization_id, name=f"asset-{key}")
    db.add(asset)
    db.flush()
    finding = Finding(
        organization_id=organization_id,
        asset_id=asset.id,
        title=title or f"Finding {key}",
        severity="high",
        category="test",
        dedupe_key=f"test:{key}",
        status=status,
        version=version,
        assigned_to=assigned_to,
    )
    db.add(finding)
    db.flush()
    return finding


def _seed_finding(db, organization_id: int, key: str, **kwargs):
    finding = _make_finding(db, organization_id, key, **kwargs)
    db.commit()
    return finding


def _make_user(db, organization_id: int, username: str, role: str):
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
    db.flush()
    return user


def _headers(user) -> dict[str, str]:
    from auth.jwt import create_access_token

    return {"Authorization": f"Bearer {create_access_token(user.id)}"}


def _session_factory():
    engine = create_engine(settings.database_url, poolclass=NullPool)
    return engine, sessionmaker(bind=engine)


@pytest.fixture()
def env(db, org_factory):
    org, admin = org_factory(
        "bulk-org", "bulkadmin", "bulkadmin@example.com"
    )
    viewer = _make_user(db, org.id, "bulkviewer", "viewer")
    analyst = _make_user(db, org.id, "bulkanalyst", "analyst")
    db.commit()
    return {"org": org, "admin": admin, "viewer": viewer, "analyst": analyst}


def _event_count(db, finding_ids, event_type=None) -> int:
    from models.finding_event import FindingEvent

    db.expire_all()
    query = db.query(FindingEvent).filter(
        FindingEvent.finding_id.in_(finding_ids)
    )
    if event_type is not None:
        query = query.filter(FindingEvent.event_type == event_type)
    return query.count()


def _reload(db, model, row_id):
    db.expire_all()
    return db.query(model).filter(model.id == row_id).one()


def _current_version(db, finding_id: int) -> int:
    from models.finding import Finding

    db.expire_all()
    return db.query(Finding).filter(Finding.id == finding_id).one().version


# ── functional contract ─────────────────────────────────────────────────────


class TestBulkStatusFunctional:
    def test_bulk_status_success_multiple(self, db, client, env):
        from models.finding import Finding

        f1 = _seed_finding(db, env["org"].id, "s1", status="open")
        f2 = _seed_finding(
            db, env["org"].id, "s2", status="in_progress", version=3
        )
        response = client.post(
            STATUS_URL,
            # Descending request order must still return ascending ids.
            json={
                "items": [
                    {"id": f2.id, "version": 3},
                    {"id": f1.id, "version": 1},
                ],
                "status": "resolved",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["updated_count"] == 2
        assert [item["id"] for item in body["items"]] == sorted(
            [f1.id, f2.id]
        )
        assert all(item["changed"] for item in body["items"])
        assert all(item["status"] == "resolved" for item in body["items"])

        assert _reload(db, Finding, f1.id).version == 2
        assert _reload(db, Finding, f2.id).version == 4
        assert _event_count(db, [f1.id, f2.id], "status_change") == 2

    def test_single_item_batch(self, db, client, env):
        finding = _seed_finding(db, env["org"].id, "single")
        response = client.post(
            STATUS_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "status": "in_progress",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 200, response.text
        assert response.json()["updated_count"] == 1

    def test_exactly_100_items(self, db, client, env):
        findings = [
            _make_finding(db, env["org"].id, f"max{i}")
            for i in range(100)
        ]
        db.commit()
        response = client.post(
            STATUS_URL,
            json={
                "items": [
                    {"id": finding.id, "version": 1}
                    for finding in findings
                ],
                "status": "in_progress",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 200, response.text
        assert response.json()["updated_count"] == 100

    def test_101_items_rejected(self, client, env):
        response = client.post(
            STATUS_URL,
            json={
                "items": [
                    {"id": i, "version": 1} for i in range(1, 102)
                ],
                "status": "in_progress",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "validation_error"

    def test_empty_batch_rejected(self, client, env):
        response = client.post(
            STATUS_URL,
            json={"items": [], "status": "in_progress"},
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "validation_error"

    def test_duplicate_ids_rejected_without_writes(self, db, client, env):
        finding = _seed_finding(db, env["org"].id, "dup")
        response = client.post(
            STATUS_URL,
            json={
                "items": [
                    {"id": finding.id, "version": 1},
                    {"id": finding.id, "version": 1},
                ],
                "status": "in_progress",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "duplicate_finding_ids"
        assert _current_version(db, finding.id) == 1
        assert _event_count(db, [finding.id]) == 0

    def test_noop_status_is_not_a_mutation(self, db, client, env):
        from models.finding import Finding

        finding = _seed_finding(
            db, env["org"].id, "noop", status="resolved", version=7
        )
        response = client.post(
            STATUS_URL,
            json={
                "items": [{"id": finding.id, "version": 7}],
                "status": "resolved",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["updated_count"] == 0
        assert body["items"][0]["changed"] is False
        assert body["items"][0]["version"] == 7
        assert _current_version(db, finding.id) == 7
        assert _event_count(db, [finding.id]) == 0
        _reload(db, Finding, finding.id)

    def test_noop_still_checks_expected_version(self, db, client, env):
        finding = _seed_finding(
            db, env["org"].id, "noop-stale", status="resolved", version=7
        )
        response = client.post(
            STATUS_URL,
            json={
                "items": [{"id": finding.id, "version": 6}],
                "status": "resolved",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 409
        assert response.json()["error"]["code"] == "version_conflict"

    def test_mixed_initial_statuses(self, db, client, env):
        open_finding = _seed_finding(db, env["org"].id, "mix-open")
        progress = _seed_finding(
            db, env["org"].id, "mix-progress", status="in_progress"
        )
        response = client.post(
            STATUS_URL,
            json={
                "items": [
                    {"id": open_finding.id, "version": 1},
                    {"id": progress.id, "version": 1},
                ],
                "status": "resolved",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 200, response.text
        assert response.json()["updated_count"] == 2

    def test_false_positive_requires_justification(self, db, client, env):
        finding = _seed_finding(db, env["org"].id, "fp-missing")
        response = client.post(
            STATUS_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "status": "false_positive",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "justification_required"
        assert _current_version(db, finding.id) == 1
        assert _event_count(db, [finding.id]) == 0

        accepted = client.post(
            STATUS_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "status": "false_positive",
                "justification": "  known test artifact  ",
            },
            headers=_headers(env["admin"]),
        )
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["items"][0]["status"] == "false_positive"

    def test_accepted_risk_event_and_suppression(self, db, client, env):
        from models.finding import Finding

        finding = _seed_finding(db, env["org"].id, "risk")
        response = client.post(
            STATUS_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "status": "accepted_risk",
                "justification": "compensating control until Q2",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 200, response.text

        from models.finding_event import FindingEvent

        db.expire_all()
        event = (
            db.query(FindingEvent)
            .filter(FindingEvent.finding_id == finding.id)
            .one()
        )
        assert event.event_type == "status_change"
        assert event.old_value == "open"
        assert event.new_value == "accepted_risk"
        assert event.comment == "compensating control until Q2"
        assert event.user_id == env["admin"].id

        stored = _reload(db, Finding, finding.id)
        assert stored.suppression_reason == "compensating control until Q2"
        assert stored.suppressed_by == env["admin"].id
        assert stored.version == 2

    def test_invalid_transition_rejected_without_writes(self, db, client, env):
        finding = _seed_finding(
            db, env["org"].id, "bad-transition", status="resolved", version=2
        )
        response = client.post(
            STATUS_URL,
            json={
                "items": [{"id": finding.id, "version": 2}],
                "status": "accepted_risk",
                "justification": "nope",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "invalid_transition"
        assert _current_version(db, finding.id) == 2
        assert _event_count(db, [finding.id]) == 0


class TestBulkAssignFunctional:
    def test_bulk_assign_success_multiple(self, db, client, env):
        from models.finding import Finding

        f1 = _seed_finding(db, env["org"].id, "a1")
        f2 = _seed_finding(db, env["org"].id, "a2", version=4)
        response = client.post(
            ASSIGN_URL,
            json={
                "items": [
                    {"id": f2.id, "version": 4},
                    {"id": f1.id, "version": 1},
                ],
                "assigned_to": env["analyst"].id,
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["updated_count"] == 2
        assert [item["id"] for item in body["items"]] == sorted(
            [f1.id, f2.id]
        )
        assert all(
            item["assigned_to"] == env["analyst"].id
            for item in body["items"]
        )
        assert _reload(db, Finding, f1.id).version == 2
        assert _reload(db, Finding, f2.id).version == 5
        assert _event_count(db, [f1.id, f2.id], "assignment") == 2

    def test_assign_event_values(self, db, client, env):
        from models.finding_event import FindingEvent

        finding = _seed_finding(db, env["org"].id, "assign-event")
        response = client.post(
            ASSIGN_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "assigned_to": env["analyst"].id,
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 200, response.text
        db.expire_all()
        event = (
            db.query(FindingEvent)
            .filter(FindingEvent.finding_id == finding.id)
            .one()
        )
        assert event.event_type == "assignment"
        assert event.old_value is None
        assert event.new_value == str(env["analyst"].id)
        assert event.user_id == env["admin"].id

    def test_unassignment(self, db, client, env):
        from models.finding import Finding
        from models.finding_event import FindingEvent

        finding = _seed_finding(
            db,
            env["org"].id,
            "unassign",
            assigned_to=env["analyst"].id,
        )
        response = client.post(
            ASSIGN_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "assigned_to": None,
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["items"][0]["assigned_to"] is None
        assert body["items"][0]["changed"] is True
        stored = _reload(db, Finding, finding.id)
        assert stored.assigned_to is None
        assert stored.version == 2
        db.expire_all()
        event = (
            db.query(FindingEvent)
            .filter(FindingEvent.finding_id == finding.id)
            .one()
        )
        assert event.old_value == str(env["analyst"].id)
        assert event.new_value is None

    def test_noop_assignment(self, db, client, env):
        finding = _seed_finding(
            db,
            env["org"].id,
            "assign-noop",
            assigned_to=env["analyst"].id,
        )
        response = client.post(
            ASSIGN_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "assigned_to": env["analyst"].id,
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 200, response.text
        assert response.json()["updated_count"] == 0
        assert response.json()["items"][0]["changed"] is False
        assert _current_version(db, finding.id) == 1
        assert _event_count(db, [finding.id]) == 0

    def test_invalid_assignee_is_safe_404(self, db, client, env):
        finding = _seed_finding(db, env["org"].id, "bad-assignee")
        response = client.post(
            ASSIGN_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "assigned_to": 9_999_999,
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "assignee_not_found"
        assert _current_version(db, finding.id) == 1
        assert _event_count(db, [finding.id]) == 0

    def test_cross_org_assignee_is_safe_404(
        self, db, client, env, org_factory
    ):
        _other_org, other_user = org_factory(
            "assign-other", "assignother", "assignother@example.com"
        )
        db.commit()
        finding = _seed_finding(db, env["org"].id, "cross-assignee")
        response = client.post(
            ASSIGN_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "assigned_to": other_user.id,
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "assignee_not_found"
        assert _current_version(db, finding.id) == 1


# ── security / validation ───────────────────────────────────────────────────


class TestBulkSecurity:
    def test_unauthenticated_is_401(self, client):
        assert client.post(
            STATUS_URL,
            json={"items": [{"id": 1, "version": 1}], "status": "resolved"},
        ).status_code == 401
        assert client.post(
            ASSIGN_URL,
            json={"items": [{"id": 1, "version": 1}], "assigned_to": None},
        ).status_code == 401

    def test_viewer_denied_bulk_writes(self, db, client, env):
        finding = _seed_finding(db, env["org"].id, "viewer-denied")
        headers = _headers(env["viewer"])
        status_response = client.post(
            STATUS_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "status": "in_progress",
            },
            headers=headers,
        )
        assert status_response.status_code == 403
        assign_response = client.post(
            ASSIGN_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "assigned_to": env["viewer"].id,
            },
            headers=headers,
        )
        assert assign_response.status_code == 403
        assert _current_version(db, finding.id) == 1

    def test_analyst_normal_triage_allowed(self, db, client, env):
        finding = _seed_finding(db, env["org"].id, "analyst-triage")
        response = client.post(
            STATUS_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "status": "in_progress",
            },
            headers=_headers(env["analyst"]),
        )
        assert response.status_code == 200, response.text

    def test_analyst_denied_accepted_risk(self, db, client, env):
        finding = _seed_finding(db, env["org"].id, "analyst-risk")
        response = client.post(
            STATUS_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "status": "accepted_risk",
                "justification": "please",
            },
            headers=_headers(env["analyst"]),
        )
        assert response.status_code == 403
        assert _current_version(db, finding.id) == 1
        assert _event_count(db, [finding.id]) == 0

    def test_analyst_denied_assignment(self, db, client, env):
        finding = _seed_finding(db, env["org"].id, "analyst-assign")
        response = client.post(
            ASSIGN_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "assigned_to": env["analyst"].id,
            },
            headers=_headers(env["analyst"]),
        )
        assert response.status_code == 403
        assert _current_version(db, finding.id) == 1

    @pytest.mark.parametrize(
        "forged",
        [
            {"user_id": 1},
            {"organization_id": 1},
            {"event_type": "status_change"},
            {"created_at": "2020-01-01T00:00:00Z"},
            {"finding_id": 1},
        ],
    )
    def test_forged_fields_rejected_on_item(
        self, db, client, env, forged
    ):
        finding = _seed_finding(db, env["org"].id, "forged-item")
        item = {"id": finding.id, "version": 1, **forged}
        response = client.post(
            STATUS_URL,
            json={"items": [item], "status": "in_progress"},
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] == "validation_error"
        assert _current_version(db, finding.id) == 1

    @pytest.mark.parametrize(
        "forged",
        [
            {"user_id": 1},
            {"organization_id": 1},
            {"event_type": "status_change"},
            {"created_at": "2020-01-01T00:00:00Z"},
            {"finding_id": 1},
        ],
    )
    def test_forged_fields_rejected_on_top_level(
        self, db, client, env, forged
    ):
        finding = _seed_finding(db, env["org"].id, "forged-top")
        body = {
            "items": [{"id": finding.id, "version": 1}],
            "status": "in_progress",
            **forged,
        }
        response = client.post(
            STATUS_URL, json=body, headers=_headers(env["admin"])
        )
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] == "validation_error"

    def test_forged_fields_rejected_on_assign(self, db, client, env):
        finding = _seed_finding(db, env["org"].id, "forged-assign")
        response = client.post(
            ASSIGN_URL,
            json={
                "items": [
                    {
                        "id": finding.id,
                        "version": 1,
                        "user_id": 1,
                    }
                ],
                "assigned_to": env["analyst"].id,
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "validation_error"


# ── tenant isolation ────────────────────────────────────────────────────────


class TestBulkTenantIsolation:
    def test_cross_tenant_item_is_safe_404(self, db, client, env, org_factory):
        other_org, _other_admin = org_factory(
            "bulk-other-org", "bulkotheradmin", "bulkother@example.com"
        )
        foreign = _seed_finding(
            db, other_org.id, "foreign", title="FOREIGN-SECRET-TITLE"
        )
        response = client.post(
            STATUS_URL,
            json={
                "items": [{"id": foreign.id, "version": 1}],
                "status": "in_progress",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "finding_not_found"
        assert "FOREIGN-SECRET-TITLE" not in response.text
        assert str(other_org.id) not in response.text
        assert _current_version(db, foreign.id) == 1
        assert _event_count(db, [foreign.id]) == 0

    def test_mixed_tenant_batch_has_no_partial_writes(
        self, db, client, env, org_factory
    ):
        from models.finding import Finding

        other_org, _other_admin = org_factory(
            "bulk-other-org2", "bulkotheradmin2", "bulkother2@example.com"
        )
        own = _seed_finding(db, env["org"].id, "mixed-own")
        foreign = _seed_finding(
            db, other_org.id, "mixed-foreign", title="MIXED-FOREIGN-SECRET"
        )
        response = client.post(
            STATUS_URL,
            json={
                "items": [
                    {"id": own.id, "version": 1},
                    {"id": foreign.id, "version": 1},
                ],
                "status": "resolved",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "finding_not_found"
        assert "MIXED-FOREIGN-SECRET" not in response.text
        assert str(other_org.id) not in response.text
        assert _reload(db, Finding, own.id).version == 1
        assert _reload(db, Finding, own.id).status == "open"
        assert _event_count(db, [own.id]) == 0
        assert _current_version(db, foreign.id) == 1

    def test_mixed_tenant_assignment_has_no_partial_writes(
        self, db, client, env, org_factory
    ):
        from models.finding import Finding

        other_org, _other_admin = org_factory(
            "bulk-other-org3", "bulkotheradmin3", "bulkother3@example.com"
        )
        own = _seed_finding(db, env["org"].id, "mixed-assign-own")
        foreign = _seed_finding(
            db, other_org.id, "mixed-assign-foreign"
        )
        response = client.post(
            ASSIGN_URL,
            json={
                "items": [
                    {"id": own.id, "version": 1},
                    {"id": foreign.id, "version": 1},
                ],
                "assigned_to": env["analyst"].id,
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 404
        own_after = _reload(db, Finding, own.id)
        assert own_after.version == 1
        assert own_after.assigned_to is None
        assert _event_count(db, [own.id]) == 0


# ── optimistic locking / concurrency ────────────────────────────────────────


class TestBulkConcurrency:
    def test_stale_version_on_one_item_aborts_whole_batch(
        self, db, client, env
    ):
        from models.finding import Finding

        good = _seed_finding(db, env["org"].id, "stale-good")
        stale = _seed_finding(db, env["org"].id, "stale-bad", version=3)
        response = client.post(
            STATUS_URL,
            json={
                "items": [
                    {"id": good.id, "version": 1},
                    {"id": stale.id, "version": 2},
                ],
                "status": "in_progress",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 409
        error = response.json()["error"]
        assert error["code"] == "version_conflict"
        assert error["details"]["items"] == [
            {"id": stale.id, "expected": 2, "current": 3}
        ]
        assert _reload(db, Finding, good.id).version == 1
        assert _reload(db, Finding, stale.id).version == 3
        assert _event_count(db, [good.id, stale.id]) == 0

    def test_concurrent_overlapping_bulk_requests(self, db, env):
        from app.core.errors import ConflictError
        from app.core.permissions import ROLE_PERMISSIONS
        from app.schemas.findings import BulkFindingItem
        from services.findings.bulk import bulk_update_status

        finding = _seed_finding(db, env["org"].id, "conc-overlap")
        finding_id, org_id, actor_id = (
            finding.id,
            env["org"].id,
            env["admin"].id,
        )
        engine, Session = _session_factory()
        barrier = threading.Barrier(2)
        results: list[str] = []

        def worker():
            session = Session()
            try:
                barrier.wait(timeout=5)
                bulk_update_status(
                    session,
                    organization_id=org_id,
                    actor_id=actor_id,
                    permissions=ROLE_PERMISSIONS["admin"],
                    items=[BulkFindingItem(id=finding_id, version=1)],
                    target_status="in_progress",
                )
                results.append("ok")
            except ConflictError:
                results.append("conflict")
            finally:
                session.close()

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)
        try:
            assert not any(thread.is_alive() for thread in threads)
            assert sorted(results) == ["conflict", "ok"]
            assert _current_version(db, finding_id) == 2
            assert _event_count(db, [finding_id], "status_change") == 1
        finally:
            engine.dispose()

    def test_opposite_order_batches_do_not_deadlock(self, db, env):
        from app.core.errors import ConflictError
        from app.core.permissions import ROLE_PERMISSIONS
        from app.schemas.findings import BulkFindingItem
        from services.findings.bulk import bulk_update_status

        f1 = _seed_finding(db, env["org"].id, "order-1")
        f2 = _seed_finding(db, env["org"].id, "order-2")
        first = [BulkFindingItem(id=f1.id, version=1),
                 BulkFindingItem(id=f2.id, version=1)]
        second = list(reversed(first))
        engine, Session = _session_factory()
        barrier = threading.Barrier(2)
        results: list[str] = []

        def worker(items):
            session = Session()
            try:
                barrier.wait(timeout=5)
                bulk_update_status(
                    session,
                    organization_id=env["org"].id,
                    actor_id=env["admin"].id,
                    permissions=ROLE_PERMISSIONS["admin"],
                    items=items,
                    target_status="in_progress",
                )
                results.append("ok")
            except ConflictError:
                results.append("conflict")
            finally:
                session.close()

        threads = [
            threading.Thread(target=worker, args=(first,)),
            threading.Thread(target=worker, args=(second,)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)
        try:
            assert not any(thread.is_alive() for thread in threads)
            assert sorted(results) == ["conflict", "ok"]
            assert _event_count(db, [f1.id, f2.id]) == 2
        finally:
            engine.dispose()

    def test_disjoint_batches_both_succeed(self, db, env):
        from app.core.permissions import ROLE_PERMISSIONS
        from app.schemas.findings import BulkFindingItem
        from services.findings.bulk import bulk_update_status

        findings = [
            _seed_finding(db, env["org"].id, f"disjoint-{i}")
            for i in range(4)
        ]
        left = [
            BulkFindingItem(id=findings[0].id, version=1),
            BulkFindingItem(id=findings[1].id, version=1),
        ]
        right = [
            BulkFindingItem(id=findings[2].id, version=1),
            BulkFindingItem(id=findings[3].id, version=1),
        ]
        engine, Session = _session_factory()
        barrier = threading.Barrier(2)
        results: list[str] = []
        errors: list[BaseException] = []

        def worker(items):
            session = Session()
            try:
                barrier.wait(timeout=5)
                bulk_update_status(
                    session,
                    organization_id=env["org"].id,
                    actor_id=env["admin"].id,
                    permissions=ROLE_PERMISSIONS["admin"],
                    items=items,
                    target_status="in_progress",
                )
                results.append("ok")
            except BaseException as exc:  # noqa: BLE001 - surfaced below
                errors.append(exc)
            finally:
                session.close()

        threads = [
            threading.Thread(target=worker, args=(left,)),
            threading.Thread(target=worker, args=(right,)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)
        try:
            assert not errors, errors
            assert results == ["ok", "ok"]
            assert _event_count(db, [f.id for f in findings]) == 4
        finally:
            engine.dispose()

    def test_concurrent_patch_and_bulk(self, db, env):
        from fastapi import HTTPException

        from app.api.deps import Principal
        from app.api.v1.findings import patch_finding
        from app.core.errors import ConflictError
        from app.core.permissions import ROLE_PERMISSIONS
        from app.schemas.findings import BulkFindingItem
        from services.findings.bulk import bulk_update_status
        from models.user import User

        finding = _seed_finding(db, env["org"].id, "patch-vs-bulk")
        finding_id, org_id, actor_id = (
            finding.id,
            env["org"].id,
            env["admin"].id,
        )
        engine, Session = _session_factory()
        barrier = threading.Barrier(2)
        results: list[str] = []
        errors: list[BaseException] = []

        def patch_worker():
            session = Session()
            try:
                user = (
                    session.query(User)
                    .filter(User.id == actor_id)
                    .one()
                )
                principal = Principal(
                    user=user,
                    via="jwt",
                    permissions=ROLE_PERMISSIONS["admin"],
                )
                barrier.wait(timeout=5)
                asyncio.run(
                    patch_finding(
                        finding_id=finding_id,
                        body={"status": "resolved"},
                        if_match='"1"',
                        db=session,
                        principal=principal,
                    )
                )
                results.append("patch_ok")
            except HTTPException as exc:
                if exc.status_code == 409:
                    results.append("patch_conflict")
                else:
                    errors.append(exc)
            except BaseException as exc:  # noqa: BLE001 - surfaced below
                errors.append(exc)
            finally:
                session.close()

        def bulk_worker():
            session = Session()
            try:
                barrier.wait(timeout=5)
                bulk_update_status(
                    session,
                    organization_id=org_id,
                    actor_id=actor_id,
                    permissions=ROLE_PERMISSIONS["admin"],
                    items=[BulkFindingItem(id=finding_id, version=1)],
                    target_status="in_progress",
                )
                results.append("bulk_ok")
            except ConflictError:
                results.append("bulk_conflict")
            except BaseException as exc:  # noqa: BLE001 - surfaced below
                errors.append(exc)
            finally:
                session.close()

        threads = [
            threading.Thread(target=patch_worker),
            threading.Thread(target=bulk_worker),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)
        try:
            assert not errors, errors
            assert not any(thread.is_alive() for thread in threads)
            assert sorted(results) == ["bulk_conflict", "patch_ok"] or \
                sorted(results) == ["bulk_ok", "patch_conflict"]
            assert _event_count(db, [finding_id], "status_change") == 1
        finally:
            engine.dispose()

    def test_commit_failure_rolls_back_everything(
        self, db, env, monkeypatch
    ):
        from app.core.permissions import ROLE_PERMISSIONS
        from app.schemas.findings import BulkFindingItem
        from services.findings.bulk import bulk_update_status
        from models.finding import Finding

        finding = _seed_finding(db, env["org"].id, "commit-fail")
        finding_id = finding.id

        def failing_commit():
            db.flush()
            raise RuntimeError("simulated commit failure")

        monkeypatch.setattr(db, "commit", failing_commit)
        with pytest.raises(RuntimeError, match="simulated commit failure"):
            bulk_update_status(
                db,
                organization_id=env["org"].id,
                actor_id=env["admin"].id,
                permissions=ROLE_PERMISSIONS["admin"],
                items=[BulkFindingItem(id=finding_id, version=1)],
                target_status="in_progress",
            )

        engine, Session = _session_factory()
        session = Session()
        try:
            stored = (
                session.query(Finding)
                .filter(Finding.id == finding_id)
                .one()
            )
            assert stored.status == "open"
            assert stored.version == 1
            from models.finding_event import FindingEvent

            assert (
                session.query(FindingEvent)
                .filter(FindingEvent.finding_id == finding_id)
                .count()
                == 0
            )
        finally:
            session.close()
            engine.dispose()


# ── audit / timeline ────────────────────────────────────────────────────────


class TestBulkAudit:
    def test_bulk_events_appear_in_timeline(self, db, client, env):
        finding = _seed_finding(db, env["org"].id, "timeline")
        response = client.post(
            STATUS_URL,
            json={
                "items": [{"id": finding.id, "version": 1}],
                "status": "in_progress",
            },
            headers=_headers(env["admin"]),
        )
        assert response.status_code == 200, response.text
        timeline = client.get(
            f"/api/v1/findings/{finding.id}/timeline",
            headers=_headers(env["admin"]),
        )
        assert timeline.status_code == 200, timeline.text
        items = timeline.json()["items"]
        assert any(
            item["event_type"] == "status_change"
            and item["old_value"] == "open"
            and item["new_value"] == "in_progress"
            for item in items
        )

    def test_failed_batches_create_no_events(self, db, client, env):
        finding = _seed_finding(db, env["org"].id, "no-events")
        # 409
        assert client.post(
            STATUS_URL,
            json={
                "items": [{"id": finding.id, "version": 99}],
                "status": "in_progress",
            },
            headers=_headers(env["admin"]),
        ).status_code == 409
        # 422 duplicate
        assert client.post(
            STATUS_URL,
            json={
                "items": [
                    {"id": finding.id, "version": 1},
                    {"id": finding.id, "version": 1},
                ],
                "status": "in_progress",
            },
            headers=_headers(env["admin"]),
        ).status_code == 422
        # 404
        assert client.post(
            STATUS_URL,
            json={
                "items": [{"id": 9_999_999, "version": 1}],
                "status": "in_progress",
            },
            headers=_headers(env["admin"]),
        ).status_code == 404
        assert _event_count(db, [finding.id]) == 0


# ── single-PATCH unassignment authorization fix ─────────────────────────────


class TestPatchUnassignAuthorization:
    def test_viewer_cannot_assign(self, db, client, env):
        finding = _seed_finding(db, env["org"].id, "patch-viewer-assign")
        response = client.patch(
            f"/api/v1/findings/{finding.id}",
            json={"assigned_to": env["viewer"].id},
            headers={
                "If-Match": '"1"',
                **_headers(env["viewer"]),
            },
        )
        assert response.status_code == 403, response.text

    def test_viewer_cannot_unassign(self, db, client, env):
        from models.finding import Finding

        finding = _seed_finding(
            db,
            env["org"].id,
            "patch-viewer-unassign",
            assigned_to=env["analyst"].id,
        )
        response = client.patch(
            f"/api/v1/findings/{finding.id}",
            json={"assigned_to": None},
            headers={
                "If-Match": '"1"',
                **_headers(env["viewer"]),
            },
        )
        assert response.status_code == 403, response.text
        stored = _reload(db, Finding, finding.id)
        assert stored.assigned_to == env["analyst"].id
        assert stored.version == 1

    def test_admin_can_assign_and_unassign(self, db, client, env):
        from models.finding import Finding

        finding = _seed_finding(db, env["org"].id, "patch-admin")
        headers = _headers(env["admin"])

        assigned = client.patch(
            f"/api/v1/findings/{finding.id}",
            json={"assigned_to": env["analyst"].id},
            headers={"If-Match": '"1"', **headers},
        )
        assert assigned.status_code == 200, assigned.text
        assert assigned.json()["assigned_to"] == env["analyst"].id
        assert assigned.json()["version"] == 2

        unassigned = client.patch(
            f"/api/v1/findings/{finding.id}",
            json={"assigned_to": None},
            headers={"If-Match": '"2"', **headers},
        )
        assert unassigned.status_code == 200, unassigned.text
        assert unassigned.json()["assigned_to"] is None
        assert unassigned.json()["version"] == 3

        stored = _reload(db, Finding, finding.id)
        assert stored.assigned_to is None
        assert stored.version == 3
