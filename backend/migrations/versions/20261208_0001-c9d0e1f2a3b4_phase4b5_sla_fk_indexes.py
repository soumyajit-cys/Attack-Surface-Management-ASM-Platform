"""Phase 4b.5 Slice 5: partial indexes for finding SLA foreign keys.

Adds three partial indexes on ``findings`` that back the SLA linkage foreign
keys introduced by ``b7c8d9e0f1a2``. They lead with the referencing column so
``sla_policy_versions``/``sla_policy_rules`` deletes and per-policy joins stay
indexed. Indexes are plain (non-``CONCURRENTLY``) builds: this is a small,
additive, nullable-column index and the migration transaction is short-lived.

Revision ID: c9d0e1f2a3b4
Revises: b7c8d9e0f1a2
Create Date: 2026-12-08
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c9d0e1f2a3b4"
down_revision: Union[str, None] = "b7c8d9e0f1a2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_INDEXES = (
    (
        "ix_findings_org_sla_policy",
        ["organization_id", "sla_policy_id"],
        "sla_policy_id IS NOT NULL",
    ),
    (
        "ix_findings_sla_version",
        ["sla_policy_version_id"],
        "sla_policy_version_id IS NOT NULL",
    ),
    (
        "ix_findings_sla_rule",
        ["sla_rule_id"],
        "sla_rule_id IS NOT NULL",
    ),
)


def upgrade() -> None:
    for name, columns, predicate in _INDEXES:
        op.create_index(
            name,
            "findings",
            columns,
            postgresql_where=sa.text(predicate),
        )


def downgrade() -> None:
    for name, _columns, _predicate in _INDEXES:
        op.drop_index(name, table_name="findings")
