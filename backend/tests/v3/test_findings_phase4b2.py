"""Phase 4b.2 tests: finding comments and timeline."""

import pytest


@pytest.fixture
def finding(db, org_factory):
    from models.finding import Finding
    from models.asset import Asset

    org, user = org_factory("f4b2-org", "f4b2user", "f4b2@example.com")
    asset = Asset(organization_id=org.id, name="f4b2-asset")
    db.add(asset)
    db.flush()
    f = Finding(
        organization_id=org.id,
        asset_id=asset.id,
        title="Test finding",
        severity="high",
        category="test",
        dedupe_key="test:f4b2",
        status="open",
        version=1,
    )
    db.add(f)
    db.commit()
    return org, user, f


def _get_token(user):
    from auth.jwt import create_access_token

    return create_access_token(user.id)


class TestComments:
    def test_create_valid_comment(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        resp = client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": "This is a test comment"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 201
        assert resp.json()["comment"] == "This is a test comment"
        assert resp.json()["event_type"] == "comment"
        assert resp.json()["user_id"] == user.id

    def test_empty_comment_rejected(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        resp = client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": ""},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 422

    def test_whitespace_only_rejected(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        resp = client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": "   "},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 422

    def test_max_length_enforced(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        long_comment = "x" * 5001
        resp = client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": long_comment},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 422

    def test_cross_tenant_comment_rejected(self, finding, client, org_factory):
        org, user, f = finding
        org2, user2 = org_factory("other-org2", "otheruser2", "other2@example.com")
        token2 = _get_token(user2)
        resp = client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": "Cross-tenant comment"},
            headers={"Authorization": f"Bearer {token2}"},
        )
        assert resp.status_code == 404

    def test_cross_tenant_comments_list_rejected(self, finding, client, org_factory):
        org, user, f = finding
        org2, user2 = org_factory("other-org3", "otheruser3", "other3@example.com")
        token2 = _get_token(user2)
        resp = client.get(
            f"/api/v1/findings/{f.id}/comments",
            headers={"Authorization": f"Bearer {token2}"},
        )
        assert resp.status_code == 404


class TestTimeline:
    def test_status_event_appears(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        # Create a status change
        client.patch(
            f"/api/v1/findings/{f.id}",
            json={"status": "in_progress"},
            headers={"If-Match": f'"{f.version}"', "Authorization": f"Bearer {token}"},
        )
        resp = client.get(
            f"/api/v1/findings/{f.id}/timeline",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        events = resp.json()["items"]
        assert len(events) >= 1
        assert any(e["event_type"] == "status_change" for e in events)

    def test_comment_appears_in_timeline(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": "Timeline comment"},
            headers={"Authorization": f"Bearer {token}"},
        )
        resp = client.get(
            f"/api/v1/findings/{f.id}/timeline",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        events = resp.json()["items"]
        assert any(e["event_type"] == "comment" for e in events)
        comment_event = next(e for e in events if e["event_type"] == "comment")
        assert comment_event["comment"] == "Timeline comment"

    def test_chronological_ordering(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        client.patch(
            f"/api/v1/findings/{f.id}",
            json={"status": "in_progress"},
            headers={"If-Match": f'"{f.version}"', "Authorization": f"Bearer {token}"},
        )
        client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": "After status change"},
            headers={"Authorization": f"Bearer {token}"},
        )
        resp = client.get(
            f"/api/v1/findings/{f.id}/timeline",
            headers={"Authorization": f"Bearer {token}"},
        )
        events = resp.json()["items"]
        # Should be ordered by created_at
        for i in range(len(events) - 1):
            assert events[i]["created_at"] <= events[i + 1]["created_at"]

    def test_cross_tenant_timeline_rejected(self, finding, client, org_factory):
        org, user, f = finding
        org2, user2 = org_factory("other-org4", "otheruser4", "other4@example.com")
        token2 = _get_token(user2)
        resp = client.get(
            f"/api/v1/findings/{f.id}/timeline",
            headers={"Authorization": f"Bearer {token2}"},
        )
        assert resp.status_code == 404

    def test_timeline_pagination(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        resp = client.get(
            f"/api/v1/findings/{f.id}/timeline?page=1&page_size=1",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        assert resp.json()["page"] == 1
        assert resp.json()["page_size"] == 1
