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


class TestCommentIntegrity:
    def test_author_is_authenticated_principal(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        resp = client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": "authored"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 201
        assert resp.json()["user_id"] == user.id

    @pytest.mark.parametrize(
        "forged",
        [
            {"user_id": 424242},
            {"created_at": "2000-01-01T00:00:00+00:00"},
            {"event_type": "status_change"},
            {"organization_id": 1},
            {"finding_id": 999999},
        ],
    )
    def test_forged_fields_rejected(self, finding, client, forged):
        org, user, f = finding
        token = _get_token(user)
        resp = client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": "forged", **forged},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "unknown_fields"

    def test_unknown_field_rejected(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        resp = client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": "x", "unexpected": "y"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "unknown_fields"

    def test_comment_text_is_trimmed_before_persistence(self, finding, client, db):
        from models.finding_event import FindingEvent

        org, user, f = finding
        token = _get_token(user)
        resp = client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": "  padded text  "},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 201
        assert resp.json()["comment"] == "padded text"
        db.expire_all()
        event = (
            db.query(FindingEvent)
            .filter(FindingEvent.id == resp.json()["id"])
            .one()
        )
        assert event.comment == "padded text"

    def test_exactly_5000_chars_accepted(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        resp = client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": "x" * 5000},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 201
        assert len(resp.json()["comment"]) == 5000

    def test_5001_chars_rejected(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        resp = client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": "x" * 5001},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "comment_too_long"

    def test_unauthenticated_comment_create_rejected(self, finding, client):
        org, user, f = finding
        resp = client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": "anonymous"},
        )
        assert resp.status_code == 401

    def test_unauthenticated_comment_list_rejected(self, finding, client):
        org, user, f = finding
        resp = client.get(f"/api/v1/findings/{f.id}/comments")
        assert resp.status_code == 401

    def test_unauthenticated_timeline_rejected(self, finding, client):
        org, user, f = finding
        resp = client.get(f"/api/v1/findings/{f.id}/timeline")
        assert resp.status_code == 401

    def test_comment_does_not_modify_existing_events(self, finding, client, db):
        from models.finding_event import FindingEvent

        org, user, f = finding
        token = _get_token(user)
        headers = {"Authorization": f"Bearer {token}"}
        # Lifecycle events: open -> in_progress, then assign to this admin.
        first = client.patch(
            f"/api/v1/findings/{f.id}",
            json={"status": "in_progress"},
            headers={**headers, "If-Match": f'"{f.version}"'},
        )
        assert first.status_code == 200
        second = client.patch(
            f"/api/v1/findings/{f.id}",
            json={"assigned_to": user.id},
            headers={**headers, "If-Match": '"2"'},
        )
        assert second.status_code == 200

        db.expire_all()
        before = {
            e.id: (e.event_type, e.old_value, e.new_value, e.comment,
                   e.user_id, e.created_at)
            for e in db.query(FindingEvent)
            .filter(FindingEvent.finding_id == f.id)
            .all()
        }
        assert len(before) == 2

        created = client.post(
            f"/api/v1/findings/{f.id}/comments",
            json={"comment": "append-only comment"},
            headers=headers,
        )
        assert created.status_code == 201

        db.expire_all()
        after = {
            e.id: (e.event_type, e.old_value, e.new_value, e.comment,
                   e.user_id, e.created_at)
            for e in db.query(FindingEvent)
            .filter(FindingEvent.finding_id == f.id,
                    FindingEvent.id.in_(list(before)))
            .all()
        }
        assert after == before
        assert (
            db.query(FindingEvent)
            .filter(
                FindingEvent.finding_id == f.id,
                FindingEvent.event_type == "comment",
            )
            .count()
            == 1
        )

    def test_commit_failure_rolls_back_comment(self, finding, client, db, monkeypatch):
        from models.finding_event import FindingEvent

        org, user, f = finding
        token = _get_token(user)

        def boom():
            raise RuntimeError("simulated commit failure")

        monkeypatch.setattr(db, "commit", boom)
        with pytest.raises(RuntimeError, match="simulated commit failure"):
            client.post(
                f"/api/v1/findings/{f.id}/comments",
                json={"comment": "must not persist"},
                headers={"Authorization": f"Bearer {token}"},
            )
        monkeypatch.undo()
        db.rollback()
        assert (
            db.query(FindingEvent)
            .filter(
                FindingEvent.finding_id == f.id,
                FindingEvent.event_type == "comment",
            )
            .count()
            == 0
        )


class TestTimelineDetails:
    def test_assignment_event_appears_in_timeline(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        headers = {"Authorization": f"Bearer {token}"}
        patched = client.patch(
            f"/api/v1/findings/{f.id}",
            json={"assigned_to": user.id},
            headers={**headers, "If-Match": f'"{f.version}"'},
        )
        assert patched.status_code == 200

        resp = client.get(f"/api/v1/findings/{f.id}/timeline", headers=headers)
        assert resp.status_code == 200
        events = resp.json()["items"]
        assignment = next(
            e for e in events if e["event_type"] == "assignment"
        )
        assert assignment["old_value"] is None
        assert assignment["new_value"] == str(user.id)
        assert assignment["user_id"] == user.id

    def test_equal_timestamps_ordered_by_ascending_id(self, finding, client, db):
        from datetime import datetime, timezone

        from sqlalchemy import func

        from models.finding_event import FindingEvent

        org, user, f = finding
        base = db.query(func.max(FindingEvent.id)).scalar() or 0
        stamp = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        # Insert the higher id first so insertion order cannot mask the
        # required ``created_at ASC, id ASC`` tie-break.
        db.add(FindingEvent(
            id=base + 2, finding_id=f.id, event_type="comment",
            user_id=user.id, comment="high id", created_at=stamp,
        ))
        db.add(FindingEvent(
            id=base + 1, finding_id=f.id, event_type="comment",
            user_id=user.id, comment="low id", created_at=stamp,
        ))
        db.commit()

        token = _get_token(user)
        resp = client.get(
            f"/api/v1/findings/{f.id}/timeline",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        items = resp.json()["items"]
        stamps = {e["created_at"] for e in items}
        assert len(stamps) == 1
        assert [e["id"] for e in items] == [base + 1, base + 2]
        assert [e["comment"] for e in items] == ["low id", "high id"]

    def test_timeline_pagination_subset_and_total(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        headers = {"Authorization": f"Bearer {token}"}
        ids = []
        for index in range(5):
            created = client.post(
                f"/api/v1/findings/{f.id}/comments",
                json={"comment": f"comment-{index}"},
                headers=headers,
            )
            assert created.status_code == 201
            ids.append(created.json()["id"])
        ids.sort()

        first = client.get(
            f"/api/v1/findings/{f.id}/timeline?page=1&page_size=2",
            headers=headers,
        ).json()
        assert first["total"] == 5
        assert [e["id"] for e in first["items"]] == ids[0:2]

        second = client.get(
            f"/api/v1/findings/{f.id}/timeline?page=2&page_size=2",
            headers=headers,
        ).json()
        assert [e["id"] for e in second["items"]] == ids[2:4]

        third = client.get(
            f"/api/v1/findings/{f.id}/timeline?page=3&page_size=2",
            headers=headers,
        ).json()
        assert [e["id"] for e in third["items"]] == ids[4:5]

        comments = client.get(
            f"/api/v1/findings/{f.id}/comments?page=1&page_size=2",
            headers=headers,
        ).json()
        assert comments["total"] == 5
        assert len(comments["items"]) == 2

    def test_timeline_page_zero_rejected(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        resp = client.get(
            f"/api/v1/findings/{f.id}/timeline?page=0",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 422

    def test_timeline_page_size_zero_rejected(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        resp = client.get(
            f"/api/v1/findings/{f.id}/timeline?page_size=0",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 422

    def test_comments_oversized_page_size_rejected(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        resp = client.get(
            f"/api/v1/findings/{f.id}/comments?page_size=101",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 422

    def test_timeline_oversized_page_size_rejected(self, finding, client):
        org, user, f = finding
        token = _get_token(user)
        resp = client.get(
            f"/api/v1/findings/{f.id}/timeline?page_size=201",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 422

    def test_accepted_risk_remains_status_change_event(self, finding, client):
        """Documented contract: accepted_risk is status_change/new_value.

        Historical events are not reinterpreted and no separate
        ``accepted_risk`` event type is introduced (see docs/API.md).
        """
        org, user, f = finding
        token = _get_token(user)
        headers = {"Authorization": f"Bearer {token}"}
        patched = client.patch(
            f"/api/v1/findings/{f.id}",
            json={"status": "accepted_risk", "justification": "risk accepted"},
            headers={**headers, "If-Match": f'"{f.version}"'},
        )
        assert patched.status_code == 200

        items = client.get(
            f"/api/v1/findings/{f.id}/timeline", headers=headers
        ).json()["items"]
        event = next(
            e for e in items
            if e["event_type"] == "status_change"
            and e["new_value"] == "accepted_risk"
        )
        assert event["comment"] == "risk accepted"
        assert event["user_id"] == user.id
        assert not any(e["event_type"] == "accepted_risk" for e in items)
