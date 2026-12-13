"""Phase 4b.5 Slice 6: SLA recalculation run records.

Design section 3 does not define a job table, but the recalculation job needs a
durable run record for the status endpoint and a committed keyset cursor so a
crashed worker can resume. This revision adds one additive, tenant-scoped
table on top of ``c9d0e1f2a3b4`` and performs no finding writes. The full
downgrade drops only the new table.

Revision ID: d0e1f2a3b4c5
Revises: c9d0e1f2a3b4
Create Date: 2026-12-13
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "d0e1f2a3b4c5"
down_revision: Union[str, None] = "c9d0e1f2a3b4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "sla_recalculation_runs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            sa.Integer(),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("mode", sa.String(length=16), nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            nullable=False,
            server_default=sa.text("'pending'"),
        ),
        sa.Column(
            "dry_run",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("asset_id", sa.Integer(), nullable=True),
        sa.Column("policy_id", sa.Integer(), nullable=True),
        sa.Column("cursor_finding_id", sa.Integer(), nullable=True),
        sa.Column(
            "batch_size",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("500"),
        ),
        sa.Column(
            "scanned", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "would_set", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "would_change",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "would_baseline",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "unchanged",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "ineligible",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "snapshot_severity_drift",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "written", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "baselined", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.Column(
            "requested_by",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "mode IN ('backfill', 'recalculate')",
            name="ck_sla_recalc_mode",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'running', 'completed', 'failed')",
            name="ck_sla_recalc_status",
        ),
        sa.CheckConstraint(
            "batch_size > 0 AND batch_size <= 5000",
            name="ck_sla_recalc_batch_size",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "asset_id"],
            ["assets.organization_id", "assets.id"],
            name="fk_sla_recalc_asset",
            ondelete="SET NULL (asset_id)",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "policy_id"],
            ["sla_policies.organization_id", "sla_policies.id"],
            name="fk_sla_recalc_policy",
            ondelete="SET NULL (policy_id)",
        ),
    )

    op.create_index(
        "ix_sla_recalculation_runs_organization_id",
        "sla_recalculation_runs",
        ["organization_id"],
    )
    op.create_index(
        "uq_sla_recalc_one_active",
        "sla_recalculation_runs",
        ["organization_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('pending','running')"),
    )
    op.create_index(
        "ix_sla_recalc_org_requested",
        "sla_recalculation_runs",
        ["organization_id", "requested_at"],
    )


def downgrade() -> None:
    op.drop_table("sla_recalculation_runs")
