"""SLA recalculation run records (Phase 4b.5, Slice 6).

One row per requested backfill/recalculation. Rows are tenant-scoped, carry
the keyset cursor and counters needed to resume after a crash, and are the
authoritative source for the status endpoint. A partial unique index enforces
at most one ``pending``/``running`` run per organization.

The table is deliberately append-mostly: a terminal run is never mutated again
except by an explicit resume, and no finding rows are referenced by FK (the
cursor is a plain ``id`` watermark so finding deletion cannot break a run).
"""

from __future__ import annotations

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func

from models.base import Base


class SlaRecalculationRun(Base):
    __tablename__ = "sla_recalculation_runs"

    __table_args__ = (
        CheckConstraint(
            "mode IN ('backfill', 'recalculate')",
            name="ck_sla_recalc_mode",
        ),
        CheckConstraint(
            "status IN ('pending', 'running', 'completed', 'failed')",
            name="ck_sla_recalc_status",
        ),
        CheckConstraint(
            "batch_size > 0 AND batch_size <= 5000",
            name="ck_sla_recalc_batch_size",
        ),
        # Composite tenant FKs mirror the findings/policy convention. ``SET
        # NULL (col)`` (PostgreSQL 15+) nulls only the optional scope column;
        # the organization id is never wiped.
        ForeignKeyConstraint(
            ["organization_id", "asset_id"],
            ["assets.organization_id", "assets.id"],
            name="fk_sla_recalc_asset",
            ondelete="SET NULL (asset_id)",
        ),
        ForeignKeyConstraint(
            ["organization_id", "policy_id"],
            ["sla_policies.organization_id", "sla_policies.id"],
            name="fk_sla_recalc_policy",
            ondelete="SET NULL (policy_id)",
        ),
        Index(
            "uq_sla_recalc_one_active",
            "organization_id",
            unique=True,
            postgresql_where=text("status IN ('pending','running')"),
        ),
        Index("ix_sla_recalc_org_requested", "organization_id", "requested_at"),
    )

    id = Column(
        UUID(as_uuid=True),
        primary_key=True,
        server_default=func.gen_random_uuid(),
    )

    organization_id = Column(
        Integer,
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    mode = Column(String(16), nullable=False)

    status = Column(String(16), nullable=False, server_default="pending")

    dry_run = Column(Boolean, nullable=False, server_default=text("false"))

    asset_id = Column(Integer, nullable=True)

    policy_id = Column(Integer, nullable=True)

    # Keyset watermark: only findings with id > cursor are considered next.
    cursor_finding_id = Column(Integer, nullable=True)

    batch_size = Column(Integer, nullable=False, server_default="500")

    # Counters. ``would_*`` are populated for dry runs and real runs alike so
    # a dry run's counts can be compared with the run that follows it.
    scanned = Column(Integer, nullable=False, server_default="0")
    would_set = Column(Integer, nullable=False, server_default="0")
    would_change = Column(Integer, nullable=False, server_default="0")
    would_baseline = Column(Integer, nullable=False, server_default="0")
    unchanged = Column(Integer, nullable=False, server_default="0")
    ineligible = Column(Integer, nullable=False, server_default="0")
    snapshot_severity_drift = Column(
        Integer, nullable=False, server_default="0"
    )
    written = Column(Integer, nullable=False, server_default="0")
    baselined = Column(Integer, nullable=False, server_default="0")

    error_detail = Column(Text, nullable=True)

    requested_by = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    requested_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    started_at = Column(DateTime(timezone=True), nullable=True)

    finished_at = Column(DateTime(timezone=True), nullable=True)

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )
