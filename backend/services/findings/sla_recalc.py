"""Shared SLA recalculation/backfill service (Phase 4b.5, Slice 6).

One implementation is used by the API task and by the operator script:

- ``backfill`` evaluates only findings with ``sla_evaluated_at IS NULL``;
- ``recalculate`` re-evaluates findings that already have a snapshot, reusing
  the anchor stored there so a reopen's restarted clock is preserved.

The service never duplicates clock logic: it calls the Slice 3 ``evaluate`` /
``resolve_anchor`` helpers and the Slice 5 snapshot/event helpers. Every query
is scoped to one ``organization_id`` and only risk-bearing statuses are ever
touched (dismissed findings are excluded).

Job mechanics (design section 7, maintainer decisions):

- one pinned bundle map per run (asset ids are paged, never ``None``);
- keyset pagination on ``findings.id`` with a constant batch size;
- one transaction per batch: the run row is locked, the batch rows are locked
  with ``FOR UPDATE`` and a ``lock_timeout``, then the cursor and counters are
  committed together with the writes;
- a lock timeout retries the batch up to three times, then marks the run
  ``failed`` while leaving the cursor intact for a later resume.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import case, func, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.errors import ConflictError, NotFoundError, ValidationError
from models import Finding, SlaRecalculationRun
from models.finding_event import FindingEvent
from models.sla_policy import SlaPolicy
from models.user import User
from services.findings.sla import (
    SLA_CHANGE_EVENT_TYPE,
    SlaBundle,
    SlaClockChange,
    SlaEvaluation,
    assert_bundle_organization,
    evaluate,
    evaluation_columns,
    resolve_anchor,
    resolve_for_assets,
    resolve_for_org,
    sla_event_comment,
)
from services.findings.status_filters import RISK_BEARING_STATUSES
from utils.logger import logger

MODE_BACKFILL = "backfill"
MODE_RECALCULATE = "recalculate"
MODES = frozenset({MODE_BACKFILL, MODE_RECALCULATE})

DEFAULT_BATCH_SIZE = 500
MAX_BATCH_SIZE = 5000
ASSET_PAGE_SIZE = 5000
LOCK_TIMEOUT = "3s"
MAX_BATCH_RETRIES = 3

#: A pending/running run whose row has not been touched for this long is
#: considered abandoned (lost task or hard-killed worker). ``updated_at`` is
#: bumped by every batch commit, so this measures real progress.
STALE_RUN_MINUTES = 30

_AUDIT_COMPLETED = "sla_policy.recalculation_completed"
_AUDIT_ABANDONED = "sla_policy.recalculation_abandoned"
_SYSTEM_ACTOR = "system:sla_recalculation"


class _AbandonedSentinel:
    """Marker returned by ``_process_batch`` for a terminal abandoned run."""

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "ABANDONED"


#: Returned by :func:`_process_batch` when ``create_run`` terminally failed the
#: run as stale. The execution loop stops without writing.
ABANDONED = _AbandonedSentinel()


def _is_abandoned(run: SlaRecalculationRun | None) -> bool:
    """True when ``create_run`` terminally failed the run as stale.

    Such a run is final: it never runs, writes or changes again. Only a new
    run may make progress for the organization.
    """
    return (
        run is not None
        and run.status == "failed"
        and run.error_detail == "abandoned"
    )


# ── small helpers ───────────────────────────────────────────────────────────


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _same_instant(a: datetime | None, b: datetime | None) -> bool:
    if a is None or b is None:
        return a is None and b is None
    return _utc(a) == _utc(b)


def _mode_predicate(run: SlaRecalculationRun):
    predicate = Finding.status.in_(RISK_BEARING_STATUSES)
    if run.mode == MODE_BACKFILL:
        return predicate & Finding.sla_evaluated_at.is_(None)
    return predicate & Finding.sla_evaluated_at.is_not(None)


def _scope_filters(run: SlaRecalculationRun) -> list[Any]:
    filters: list[Any] = [Finding.organization_id == run.organization_id]
    if run.asset_id is not None:
        filters.append(Finding.asset_id == run.asset_id)
    if run.policy_id is not None:
        filters.append(Finding.sla_policy_id == run.policy_id)
    return filters


def _eligible_query(db: Session, run: SlaRecalculationRun):
    return db.query(Finding).filter(*_scope_filters(run), _mode_predicate(run))


def _snapshot_anchor(
    finding: Finding, now: datetime
) -> tuple[datetime, str]:
    """Reuse the stored anchor (recalculate) or fall back to the backfill rule."""
    snapshot = finding.sla_evaluation
    if isinstance(snapshot, dict):
        raw_anchor = snapshot.get("anchor")
        raw_source = snapshot.get("anchor_source")
        if isinstance(raw_anchor, str) and isinstance(raw_source, str):
            try:
                return _utc(datetime.fromisoformat(raw_anchor)), raw_source
            except ValueError:
                pass
    return resolve_anchor(finding.first_seen_at, finding.created_at, now)


def _snapshot_severity_drift(finding: Finding) -> bool:
    snapshot = finding.sla_evaluation
    if not isinstance(snapshot, dict):
        return False
    evaluated = snapshot.get("evaluated")
    if not isinstance(evaluated, dict):
        return False
    return (
        evaluated.get("severity") != finding.severity
        or evaluated.get("category") != finding.category
    )


def _result_differs(finding: Finding, evaluation: SlaEvaluation) -> bool:
    return not (
        _same_instant(finding.due_date, evaluation.due_at)
        and finding.sla_policy_id == evaluation.policy_id
        and finding.sla_policy_version_id == evaluation.policy_version_id
        and finding.sla_rule_id == evaluation.rule_id
    )


def _snapshot_for(run: SlaRecalculationRun, evaluation: SlaEvaluation) -> dict[str, Any]:
    snapshot = evaluation.to_snapshot()
    snapshot["reason"] = run.mode
    snapshot["run_id"] = str(run.id)
    return snapshot


def _baseline_action(
    finding: Finding, new_due: datetime | None, now: datetime
) -> str | None:
    """Classify the ``sla_alerted_at`` action for a new due date.

    Returns ``"clear"`` (future due), ``"set"`` (already breached, no prior
    alert) or ``None`` (no change / NULL due / already alerted).
    """
    if new_due is None:
        return None
    if _utc(new_due) > now:
        return "clear"
    if finding.sla_alerted_at is None:
        return "set"
    return None


def _actor_for(db: Session, run: SlaRecalculationRun) -> str:
    if run.requested_by is None:
        return _SYSTEM_ACTOR
    user = db.get(User, run.requested_by)
    return user.username if user is not None else _SYSTEM_ACTOR


def _is_lock_timeout(exc: OperationalError) -> bool:
    original = getattr(exc, "orig", None)
    if getattr(original, "pgcode", None) == "55P03":
        return True
    return "lock timeout" in str(exc).lower()


# ── run creation ────────────────────────────────────────────────────────────


def _validate_scope(
    db: Session,
    organization_id: int,
    *,
    asset_id: int | None,
    policy_id: int | None,
) -> None:
    if asset_id is not None:
        from models import Asset

        exists = (
            db.query(Asset.id)
            .filter(
                Asset.id == asset_id,
                Asset.organization_id == organization_id,
            )
            .first()
        )
        if exists is None:
            raise NotFoundError("Asset not found", code="asset_not_found")
    if policy_id is not None:
        exists = (
            db.query(SlaPolicy.id)
            .filter(
                SlaPolicy.id == policy_id,
                SlaPolicy.organization_id == organization_id,
            )
            .first()
        )
        if exists is None:
            raise NotFoundError(
                "SLA policy not found", code="sla_policy_not_found"
            )


def create_run(
    db: Session,
    *,
    organization_id: int,
    mode: str,
    dry_run: bool = False,
    asset_id: int | None = None,
    policy_id: int | None = None,
    requested_by: int | None = None,
    batch_size: int = DEFAULT_BATCH_SIZE,
) -> SlaRecalculationRun:
    """Create a pending run. The caller commits (with its audit row)."""
    if mode not in MODES:
        raise ValidationError(
            "Unknown recalculation mode",
            code="sla_recalc_invalid_mode",
            details={"mode": mode},
        )
    if batch_size < 1 or batch_size > MAX_BATCH_SIZE:
        raise ValidationError(
            f"batch_size must be between 1 and {MAX_BATCH_SIZE}",
            code="sla_recalc_invalid_batch_size",
        )
    if asset_id is not None and policy_id is not None:
        raise ValidationError(
            "Only one of asset_id or policy_id may be supplied",
            code="sla_recalc_scope_conflict",
        )

    _validate_scope(
        db, organization_id, asset_id=asset_id, policy_id=policy_id
    )

    active = (
        db.query(SlaRecalculationRun)
        .filter(
            SlaRecalculationRun.organization_id == organization_id,
            SlaRecalculationRun.status.in_(("pending", "running")),
        )
        .with_for_update()
        .first()
    )
    if active is not None:
        now = datetime.now(timezone.utc)
        last_progress = _utc(
            active.updated_at or active.requested_at or now
        )
        if last_progress > now - timedelta(minutes=STALE_RUN_MINUTES):
            raise ConflictError(
                "An SLA recalculation is already in progress for this "
                "organization",
                code="sla_recalc_in_progress",
            )
        # No batch has committed for over STALE_RUN_MINUTES: the worker was
        # lost. Terminally fail the old row (releasing the partial unique
        # index) and audit it before starting the replacement.
        active.status = "failed"
        active.error_detail = "abandoned"
        active.finished_at = now
        record_audit(
            db,
            organization_id=organization_id,
            actor=_SYSTEM_ACTOR,
            action=_AUDIT_ABANDONED,
            details={
                "run_id": str(active.id),
                "mode": active.mode,
                "last_progress_at": last_progress.isoformat(),
                "stale_after_minutes": STALE_RUN_MINUTES,
            },
        )
        db.flush()

    run = SlaRecalculationRun(
        organization_id=organization_id,
        mode=mode,
        status="pending",
        dry_run=dry_run,
        asset_id=asset_id,
        policy_id=policy_id,
        batch_size=batch_size,
        requested_by=requested_by,
    )
    db.add(run)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        active = (
            db.query(SlaRecalculationRun.id)
            .filter(
                SlaRecalculationRun.organization_id == organization_id,
                SlaRecalculationRun.status.in_(("pending", "running")),
            )
            .first()
        )
        if active is not None:
            raise ConflictError(
                "An SLA recalculation is already in progress for this "
                "organization",
                code="sla_recalc_in_progress",
            ) from exc
        raise
    return run


# ── bundle pinning ──────────────────────────────────────────────────────────


def _iter_scoped_asset_ids(
    db: Session, run: SlaRecalculationRun, page_size: int = ASSET_PAGE_SIZE
) -> Iterator[list[int]]:
    """Page the distinct in-scope asset ids (never materialize the org)."""
    last: int | None = None
    while True:
        query = (
            db.query(Finding.asset_id)
            .filter(*_scope_filters(run), _mode_predicate(run))
            .distinct()
            .order_by(Finding.asset_id.asc())
            .limit(page_size)
        )
        if last is not None:
            query = query.filter(Finding.asset_id > last)
        asset_ids = [row[0] for row in query.all()]
        if not asset_ids:
            return
        yield asset_ids
        last = asset_ids[-1]
        if len(asset_ids) < page_size:
            return


def _pin_bundles(
    db: Session, run: SlaRecalculationRun
) -> dict[int, SlaBundle]:
    bundles: dict[int, SlaBundle] = {}
    if run.asset_id is not None:
        page = [run.asset_id]
        bundles.update(
            resolve_for_assets(
                db, run.organization_id, asset_ids=page
            )
        )
    else:
        for page in _iter_scoped_asset_ids(db, run):
            bundles.update(
                resolve_for_assets(
                    db, run.organization_id, asset_ids=page
                )
            )
    return bundles


# ── batch processing ────────────────────────────────────────────────────────


def _mark_failed(db: Session, run_id: uuid.UUID, detail: str) -> None:
    db.rollback()
    run = (
        db.query(SlaRecalculationRun)
        .filter(SlaRecalculationRun.id == run_id)
        .with_for_update()
        .populate_existing()
        .first()
    )
    if run is None or run.status == "completed" or _is_abandoned(run):
        # A live worker that errors after ``create_run`` abandoned the run must
        # not resurrect it or rewrite the terminal marker.
        db.commit()
        return
    run.status = "failed"
    run.error_detail = detail[:2000]
    db.commit()


def _finish_run(db: Session, run: SlaRecalculationRun, now: datetime) -> None:
    if _is_abandoned(run):
        # Defensive: no status writer may overwrite the terminal marker.
        return
    run.status = "completed"
    run.finished_at = datetime.now(timezone.utc)
    run.error_detail = None
    record_audit(
        db,
        organization_id=run.organization_id,
        actor=_actor_for(db, run),
        action=_AUDIT_COMPLETED,
        details={
            "run_id": str(run.id),
            "mode": run.mode,
            "dry_run": run.dry_run,
            "scanned": run.scanned,
            "would_set": run.would_set,
            "would_change": run.would_change,
            "would_baseline": run.would_baseline,
            "unchanged": run.unchanged,
            "ineligible": run.ineligible,
            "snapshot_severity_drift": run.snapshot_severity_drift,
            "written": run.written,
            "baselined": run.baselined,
        },
    )


def _apply_finding(
    db: Session,
    run: SlaRecalculationRun,
    finding: Finding,
    bundle: SlaBundle,
    now: datetime,
    events: list[FindingEvent],
) -> None:
    assert_bundle_organization(bundle, run.organization_id)

    if run.mode == MODE_BACKFILL:
        anchor, anchor_source = resolve_anchor(
            finding.first_seen_at, finding.created_at, now
        )
    else:
        anchor, anchor_source = _snapshot_anchor(finding, now)

    evaluation = evaluate(
        bundle,
        {"severity": finding.severity, "category": finding.category},
        anchor=anchor,
        anchor_source=anchor_source,
        evaluated_at=now,
    )

    drift = (
        run.mode == MODE_RECALCULATE
        and _snapshot_severity_drift(finding)
    )
    result_differs = (
        run.mode == MODE_BACKFILL
        or _result_differs(finding, evaluation)
    )
    should_write = result_differs or drift

    if run.mode == MODE_BACKFILL:
        run.would_set += 1
    elif should_write:
        run.would_change += 1
    else:
        run.unchanged += 1

    if drift:
        run.snapshot_severity_drift += 1

    baseline = _baseline_action(finding, evaluation.due_at, now)
    if baseline == "set" and should_write:
        run.would_baseline += 1

    if not should_write or run.dry_run:
        return

    old_due = finding.due_date
    old_policy_id = finding.sla_policy_id
    old_policy_version_id = finding.sla_policy_version_id

    columns = evaluation_columns(evaluation)
    columns["sla_evaluation"] = _snapshot_for(run, evaluation)
    for key, value in columns.items():
        setattr(finding, key, value)

    if baseline == "clear":
        finding.sla_alerted_at = None
    elif baseline == "set":
        finding.sla_alerted_at = now
        run.baselined += 1

    run.written += 1

    # The initial backfill records no per-finding event; only a recalculation
    # that changes an existing non-NULL deadline emits one.
    if (
        run.mode == MODE_RECALCULATE
        and result_differs
        and old_due is not None
    ):
        change = SlaClockChange(
            patch={},
            reason=MODE_RECALCULATE,
            old_due_at=old_due,
            new_due_at=evaluation.due_at,
            old_policy_id=old_policy_id,
            new_policy_id=evaluation.policy_id,
            old_policy_version_id=old_policy_version_id,
            new_policy_version_id=evaluation.policy_version_id,
        )
        events.append(
            FindingEvent(
                finding_id=finding.id,
                event_type=SLA_CHANGE_EVENT_TYPE,
                user_id=None,
                comment=sla_event_comment(change),
            )
        )


def _process_batch(
    db: Session,
    run_id: uuid.UUID,
    bundles: dict[int, SlaBundle],
    default_bundle: SlaBundle,
    now: datetime,
) -> bool | _AbandonedSentinel:
    """Process one batch in its own transaction.

    Returns True when finished, ``ABANDONED`` when the run was terminally
    failed as stale by ``create_run``, and False to continue.
    """
    # Bound the wait for a concurrent worker (and for PATCH/bulk/rescan row
    # locks) before taking any lock.
    db.execute(text(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'"))

    run = (
        db.query(SlaRecalculationRun)
        .filter(SlaRecalculationRun.id == run_id)
        .with_for_update()
        .populate_existing()
        .first()
    )
    if run is None or run.status == "completed":
        db.rollback()
        return True
    if _is_abandoned(run):
        # ``create_run`` terminally failed this stale run and started a
        # replacement. Stop the live worker before it mutates anything.
        db.rollback()
        logger.info("sla_recalc_abandoned_noop run_id=%s", run_id)
        return ABANDONED
    if run.status not in ("pending", "running", "failed"):
        db.rollback()
        return True

    run.status = "running"
    run.error_detail = None

    cursor = run.cursor_finding_id or 0
    query = _eligible_query(db, run).filter(Finding.id > cursor)
    findings = (
        query.order_by(Finding.id.asc())
        .limit(run.batch_size)
        .with_for_update()
        .populate_existing()
        .all()
    )

    events: list[FindingEvent] = []
    if not findings:
        _finish_run(db, run, now)
        db.commit()
        return True

    for finding in findings:
        bundle = bundles.get(finding.asset_id)
        if bundle is None:
            # A finding created after the pin uses the pinned org default; it
            # never triggers a mid-run policy lookup.
            bundle = default_bundle
        _apply_finding(db, run, finding, bundle, now, events)

    if events:
        db.add_all(events)
    run.cursor_finding_id = findings[-1].id
    run.scanned += len(findings)
    db.commit()

    if len(findings) < run.batch_size:
        # Finish explicitly so the completed audit row lands in a transaction
        # with no finding writes.
        _finish_run(db, run, now)
        db.commit()
        return True
    return False


# ── execution ───────────────────────────────────────────────────────────────


def execute_run(db: Session, run_id: uuid.UUID) -> SlaRecalculationRun:
    """Run (or resume) one recalculation to completion."""
    run = db.get(SlaRecalculationRun, run_id)
    if run is None:
        raise NotFoundError(
            "SLA recalculation run not found", code="sla_recalc_not_found"
        )
    if run.status == "completed":
        return run

    # Establish the job's single ``now`` exactly once; a resume reuses it so
    # baselining stays stable across process restarts.
    run = (
        db.query(SlaRecalculationRun)
        .filter(SlaRecalculationRun.id == run_id)
        .with_for_update()
        .populate_existing()
        .first()
    )
    if run is None:
        db.rollback()
        raise NotFoundError(
            "SLA recalculation run not found", code="sla_recalc_not_found"
        )
    if run.status == "completed":
        db.rollback()
        return run
    if _is_abandoned(run):
        # Terminal stale run: a redelivered task or manual re-invocation must
        # not run, write or change it. Only a replacement run may proceed.
        db.rollback()
        logger.info("sla_recalc_abandoned_noop run_id=%s", run_id)
        return run

    if run.started_at is None:
        run.started_at = datetime.now(timezone.utc)
    now = _utc(run.started_at)
    run.status = "running"
    run.error_detail = None

    if run.cursor_finding_id is None and run.scanned == 0:
        total, eligible = (
            db.query(
                func.count(Finding.id),
                func.count(case((_mode_predicate(run), 1))),
            )
            .filter(*_scope_filters(run))
            .one()
        )
        run.ineligible = int(total or 0) - int(eligible or 0)

    db.commit()

    # Pin policy bundles once for the whole run. Paging keeps the asset-id
    # query bounded regardless of fleet size.
    try:
        bundles = _pin_bundles(db, run)
        default_bundle = resolve_for_org(db, run.organization_id)
        # Close the read transaction so each batch starts cleanly.
        db.rollback()
    except Exception as exc:  # noqa: BLE001 - persist a resumable failure
        _mark_failed(db, run_id, f"{type(exc).__name__}: {exc}")
        raise

    attempts = 0
    try:
        while True:
            try:
                finished = _process_batch(
                    db, run_id, bundles, default_bundle, now
                )
                attempts = 0
            except OperationalError as exc:
                db.rollback()
                if not _is_lock_timeout(exc):
                    raise
                attempts += 1
                if attempts >= MAX_BATCH_RETRIES:
                    _mark_failed(db, run_id, "lock_timeout")
                    break
                time.sleep(0.05 * attempts)
                continue
            if finished is ABANDONED:
                break
            if finished:
                break
    except Exception as exc:  # noqa: BLE001 - persist a resumable failure
        _mark_failed(db, run_id, f"{type(exc).__name__}: {exc}")
        raise

    return db.get(SlaRecalculationRun, run_id)
