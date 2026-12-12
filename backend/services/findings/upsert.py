"""Single upsert helper for Finding persistence.

All writers (discovery_tasks, cve_tasks, etc.) MUST use this helper
instead of direct Finding() inserts.

Phase 4b.5 Slice 5 adds insert-time SLA evaluation and severity-escalation
clock handling. Job callers resolve one pinned :class:`SlaBundle` per asset and
pass it in; every other caller gets a per-asset resolution. A plain rescan
never touches ``due_date`` or any ``sla_*`` column: only a severity escalation
(under the held row lock) may rewrite the deadline and snapshot.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import literal_column
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from models.finding import Finding
from models.finding_event import FindingEvent
from services.findings.sla import (
    SLA_CHANGE_EVENT_TYPE,
    SlaBundle,
    apply_severity_change,
    assert_bundle_organization,
    evaluate_finding,
    evaluation_columns,
    resolve_for_asset,
    sla_event_comment,
)


def upsert_finding(
    db: Session,
    org_id: int,
    asset_id: int,
    dedupe_key: str,
    bundle: SlaBundle | None = None,
    **fields: Any,
) -> tuple[Finding, bool]:
    """Insert or update a finding by (org_id, asset_id, dedupe_key).

    Uses INSERT ... ON CONFLICT ... RETURNING (xmax = 0) to determine
    whether a new row was inserted (created=True) or an existing row
    was updated (created=False).

    On insert: sets all provided fields + first_seen_at = now, and evaluates
    the pinned ``bundle`` against the first-seen anchor to persist
    ``due_date``/``sla_*``/``sla_evaluation`` (matched or not).

    On conflict: updates ONLY fields that are explicitly provided (non-None).
    Never overwrites existing values with NULL. Never touches workflow
    fields (status, assigned_to, due_date, suppression_*) unless explicitly
    passed for a severity escalation. SLA columns change only when a severity
    escalation under the current bundle makes the deadline earlier (or fills
    a NULL deadline). Sets last_seen_at = now and last_seen_scan_id on every
    sighting. Sets updated_at on conflict. Returns a fresh instance.

    ``bundle`` is pinned once per job/request by the caller. When omitted the
    effective bundle for this asset is resolved here, never per finding inside
    a job loop.
    """
    now = datetime.now(timezone.utc)

    if bundle is None:
        bundle = resolve_for_asset(db, org_id, asset_id)
    assert_bundle_organization(bundle, org_id)

    incoming_severity = fields.get("severity", "info")
    incoming_category = fields.get("category")
    first_seen_at = fields.get("first_seen_at")

    # Insert-time evaluation: always persist a snapshot, even when unmatched
    # (due_date NULL, matched=false), so ``sla_evaluated_at IS NULL`` keeps
    # meaning "never evaluated" for the Slice 6 recalculation/backfill.
    insert_evaluation = evaluate_finding(
        bundle,
        {
            "severity": incoming_severity,
            "category": incoming_category
            if incoming_category is not None
            else "general",
        },
        first_seen_at=first_seen_at,
        created_at=None,
        evaluated_at=now,
    )

    # Build insert values.
    values: dict[str, Any] = {
        "organization_id": org_id,
        "asset_id": asset_id,
        "dedupe_key": dedupe_key,
        "title": fields.get("title", ""),
        "severity": incoming_severity,
        "category": fields.get("category", "general"),
        "first_seen_at": fields.get("first_seen_at", now),
        "last_seen_at": fields.get("last_seen_at", now),
        "last_seen_scan_id": fields.get("last_seen_scan_id"),
        "updated_at": now,
    }
    for key in (
        "description",
        "recommendation",
        "confidence",
        "source_module",
        "target_host",
        "cve_ids",
        "cvss_score",
    ):
        if fields.get(key) is not None:
            values[key] = fields[key]
    values.update(evaluation_columns(insert_evaluation))

    # On conflict: update only provided (non-None) fields.
    update_set: dict[str, Any] = {}
    for key in (
        "title",
        "severity",
        "category",
        "description",
        "recommendation",
        "confidence",
        "source_module",
        "target_host",
        "cve_ids",
        "cvss_score",
    ):
        if fields.get(key) is not None:
            update_set[key] = fields[key]
    update_set["last_seen_at"] = fields.get("last_seen_at", now)
    if fields.get("last_seen_scan_id") is not None:
        update_set["last_seen_scan_id"] = fields["last_seen_scan_id"]
    update_set["updated_at"] = now

    # Severity escalation is the only conflict path allowed to touch SLA
    # columns. Lock the existing row (fixed order: this row only) so the
    # read-compute-write below cannot race a concurrent reopen/escalation.
    sla_change = None
    pre_existing: Finding | None = None
    if fields.get("severity") is not None:
        pre_existing = (
            db.query(Finding)
            .filter(
                Finding.organization_id == org_id,
                Finding.asset_id == asset_id,
                Finding.dedupe_key == dedupe_key,
            )
            .with_for_update()
            .first()
        )
        if pre_existing is not None:
            effective_category = (
                incoming_category
                if incoming_category is not None
                else pre_existing.category
            )
            sla_change = apply_severity_change(
                bundle,
                organization_id=org_id,
                old_severity=pre_existing.severity,
                new_severity=incoming_severity,
                category=effective_category,
                changed_at=now,
                existing_due_at=pre_existing.due_date,
                existing_policy_id=pre_existing.sla_policy_id,
                existing_policy_version_id=pre_existing.sla_policy_version_id,
            )
            if sla_change is not None:
                update_set.update(sla_change.patch)

    # Use SQLAlchemy Core with RETURNING.
    if update_set:
        stmt = (
            pg_insert(Finding)
            .values(**values)
            .on_conflict_do_update(
                index_elements=["organization_id", "asset_id", "dedupe_key"],
                set_=update_set,
            )
            .returning(Finding.id, literal_column("(xmax = 0)").label("created"))
        )
    else:
        stmt = (
            pg_insert(Finding)
            .values(**values)
            .on_conflict_do_nothing(
                index_elements=["organization_id", "asset_id", "dedupe_key"],
            )
            .returning(Finding.id, literal_column("(xmax = 0)").label("created"))
        )

    result = db.execute(stmt)
    row = result.fetchone()
    db.flush()

    if row is None:
        # Conflict occurred with do-nothing
        finding = (
            db.query(Finding)
            .filter(
                Finding.organization_id == org_id,
                Finding.asset_id == asset_id,
                Finding.dedupe_key == dedupe_key,
            )
            .first()
        )
        created = False
    else:
        finding_id, created_flag = row
        created = bool(created_flag) if created_flag is not None else False
        finding = db.query(Finding).filter(Finding.id == finding_id).first()

    if finding is not None:
        if not created and sla_change is not None:
            # Record the escalation in the same transaction as the update.
            db.add(
                FindingEvent(
                    finding_id=finding.id,
                    event_type=SLA_CHANGE_EVENT_TYPE,
                    user_id=None,
                    comment=sla_event_comment(sla_change),
                )
            )
        db.refresh(finding)
    return finding, created


def legacy_dedupe_key(title: str) -> str:
    """Generate a dedupe key for legacy title-keyed findings."""
    return f"legacy:{hashlib.md5(title.encode()).hexdigest()}"
