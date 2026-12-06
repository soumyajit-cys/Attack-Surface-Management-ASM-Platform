"""Phase 4b.5: SLA policy schema, models and migration.

Adds tenant-scoped SLA policies, immutable versions, rules, asset assignments,
the organization default pointer, finding linkage columns, a partial breach
sweep index, and a per-org seeded "Default" policy.

Revision ID: b7c8d9e0f1a2
Revises: e7f8a9b0c1d2
Create Date: 2026-12-06
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "b7c8d9e0f1a2"
down_revision: Union[str, None] = "e7f8a9b0c1d2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Idempotent per-org seeding. Reused by tests to prove re-running is safe.
SEED_SQL = """
DO $$
DECLARE
    o RECORD;
    p_id integer;
    v_id integer;
BEGIN
    FOR o IN
        SELECT id FROM organizations WHERE default_sla_policy_id IS NULL
    LOOP
        SELECT id INTO p_id
          FROM sla_policies
         WHERE organization_id = o.id
           AND lower(btrim(name)) = 'default'
           AND archived_at IS NULL
         ORDER BY id
         LIMIT 1;

        IF p_id IS NULL THEN
            INSERT INTO sla_policies (organization_id, name)
            VALUES (o.id, 'Default')
            RETURNING id INTO p_id;
        END IF;

        SELECT id INTO v_id
          FROM sla_policy_versions
         WHERE policy_id = p_id
           AND status = 'published'
         ORDER BY version_number DESC
         LIMIT 1;

        IF v_id IS NULL THEN
            SELECT id INTO v_id
              FROM sla_policy_versions
             WHERE policy_id = p_id
               AND status = 'draft'
             ORDER BY version_number DESC
             LIMIT 1;

            IF v_id IS NULL THEN
                INSERT INTO sla_policy_versions
                    (policy_id, version_number, status, edit_version)
                VALUES (p_id, 1, 'draft', 1)
                RETURNING id INTO v_id;
            END IF;

            IF NOT EXISTS (
                SELECT 1 FROM sla_policy_rules WHERE policy_version_id = v_id
            ) THEN
                INSERT INTO sla_policy_rules
                    (policy_version_id, priority, is_enabled, duration_days, conditions)
                VALUES
                    (v_id, 10, true, 7,
                     '{"schema_version": 1, "conditions": [{"field": "severity", "op": "eq", "value": "critical"}]}'::jsonb),
                    (v_id, 20, true, 14,
                     '{"schema_version": 1, "conditions": [{"field": "severity", "op": "eq", "value": "high"}]}'::jsonb),
                    (v_id, 30, true, 30,
                     '{"schema_version": 1, "conditions": [{"field": "severity", "op": "eq", "value": "medium"}]}'::jsonb),
                    (v_id, 40, true, 90,
                     '{"schema_version": 1, "conditions": [{"field": "severity", "op": "eq", "value": "low"}]}'::jsonb);
            END IF;

            UPDATE sla_policy_versions
               SET status = 'published',
                   published_at = now()
             WHERE id = v_id;
        END IF;

        UPDATE sla_policies
           SET active_version_id = v_id
         WHERE id = p_id;

        UPDATE organizations
           SET default_sla_policy_id = p_id
         WHERE id = o.id;
    END LOOP;
END;
$$;
"""


TRIGGER_SQL = """
CREATE OR REPLACE FUNCTION sla_versions_immutable() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        -- Direct deletes of a published version are rejected while its policy
        -- still exists. Cascades (policy/org deletion) are allowed: either the
        -- parent is already gone, or the RI trigger runs at a deeper level.
        IF pg_trigger_depth() <= 1
           AND EXISTS (SELECT 1 FROM sla_policies WHERE id = OLD.policy_id)
           AND OLD.status = 'published' THEN
            RAISE EXCEPTION 'published SLA policy version % is immutable', OLD.id
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN OLD;
    END IF;

    -- UPDATE: published versions are frozen. Draft edits and the one-time
    -- draft -> published transition are allowed (OLD is still 'draft').
    IF OLD.status = 'published' THEN
        RAISE EXCEPTION 'published SLA policy version % is immutable', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_sla_versions_immutable
BEFORE UPDATE OR DELETE ON sla_policy_versions
FOR EACH ROW EXECUTE FUNCTION sla_versions_immutable();

CREATE OR REPLACE FUNCTION sla_rules_immutable() RETURNS trigger AS $$
DECLARE
    v_id integer;
    v_status text;
BEGIN
    IF TG_OP = 'DELETE' THEN
        -- Allow cascades. A direct delete is rejected only while the parent
        -- version still exists and is published.
        IF pg_trigger_depth() > 1
           OR NOT EXISTS (
               SELECT 1 FROM sla_policy_versions WHERE id = OLD.policy_version_id
           ) THEN
            RETURN OLD;
        END IF;

        SELECT status INTO v_status
          FROM sla_policy_versions
         WHERE id = OLD.policy_version_id;

        IF v_status = 'published' THEN
            RAISE EXCEPTION 'rules of published SLA policy version % are immutable',
                OLD.policy_version_id
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN OLD;
    END IF;

    v_id := NEW.policy_version_id;

    SELECT status INTO v_status
      FROM sla_policy_versions
     WHERE id = v_id;

    IF v_status = 'published' THEN
        RAISE EXCEPTION 'rules of published SLA policy version % are immutable', v_id
            USING ERRCODE = 'check_violation';
    END IF;

    -- Moving a rule out of a published version is also forbidden.
    IF TG_OP = 'UPDATE' AND OLD.policy_version_id <> NEW.policy_version_id THEN
        SELECT status INTO v_status
          FROM sla_policy_versions
         WHERE id = OLD.policy_version_id;

        IF v_status = 'published' THEN
            RAISE EXCEPTION 'rules of published SLA policy version % are immutable',
                OLD.policy_version_id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_sla_rules_immutable
BEFORE INSERT OR UPDATE OR DELETE ON sla_policy_rules
FOR EACH ROW EXECUTE FUNCTION sla_rules_immutable();
"""


def upgrade() -> None:
    # 1. Tenant-composite prerequisite on assets.
    op.create_unique_constraint(
        "uq_assets_org_id",
        "assets",
        ["organization_id", "id"],
    )

    # 2. Policies (circular active-version FK added after versions exist).
    op.create_table(
        "sla_policies",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("active_version_id", sa.Integer(), nullable=True),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.Integer(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.PrimaryKeyConstraint("id", name="sla_policies_pkey"),
        sa.UniqueConstraint(
            "organization_id",
            "id",
            name="uq_sla_policies_org_id",
        ),
        sa.CheckConstraint(
            "length(btrim(name)) > 0",
            name="ck_sla_policies_name_not_blank",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_sla_policies_organization",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name="fk_sla_policies_created_by",
            ondelete="NO ACTION",
        ),
    )

    # 3. Versions.
    op.create_table(
        "sla_policy_versions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("policy_id", sa.Integer(), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            nullable=False,
            server_default="draft",
        ),
        sa.Column(
            "edit_version",
            sa.Integer(),
            nullable=False,
            server_default="1",
        ),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_by", sa.Integer(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="sla_policy_versions_pkey"),
        sa.UniqueConstraint(
            "policy_id",
            "id",
            name="uq_sla_versions_policy_row",
        ),
        sa.UniqueConstraint(
            "policy_id",
            "version_number",
            name="uq_sla_versions_number",
        ),
        sa.CheckConstraint(
            "status IN ('draft', 'published')",
            name="ck_sla_versions_status",
        ),
        sa.CheckConstraint(
            "((status = 'draft' AND published_at IS NULL) "
            "OR (status = 'published' AND published_at IS NOT NULL))",
            name="ck_sla_versions_published",
        ),
        sa.ForeignKeyConstraint(
            ["policy_id"],
            ["sla_policies.id"],
            name="fk_sla_versions_policy",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name="fk_sla_versions_created_by",
            ondelete="NO ACTION",
        ),
    )

    # 4. Circular active-version pointer (composite, deferred).
    op.create_foreign_key(
        "fk_sla_policies_active_version",
        "sla_policies",
        "sla_policy_versions",
        ["id", "active_version_id"],
        ["policy_id", "id"],
        ondelete="NO ACTION",
        deferrable=True,
        initially="DEFERRED",
    )

    # 5. Rules.
    op.create_table(
        "sla_policy_rules",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("policy_version_id", sa.Integer(), nullable=False),
        sa.Column(
            "rule_key",
            postgresql.UUID(as_uuid=True),
            nullable=False,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column(
            "is_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("duration_days", sa.Integer(), nullable=False),
        sa.Column(
            "conditions",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.PrimaryKeyConstraint("id", name="sla_policy_rules_pkey"),
        sa.UniqueConstraint(
            "policy_version_id",
            "priority",
            name="uq_sla_rules_priority",
            deferrable=True,
            initially="IMMEDIATE",
        ),
        sa.UniqueConstraint(
            "policy_version_id",
            "rule_key",
            name="uq_sla_rules_key",
        ),
        sa.CheckConstraint(
            "priority >= 0",
            name="ck_sla_rules_priority_nonneg",
        ),
        sa.CheckConstraint(
            "duration_days > 0 AND duration_days <= 3650",
            name="ck_sla_rules_duration",
        ),
        sa.ForeignKeyConstraint(
            ["policy_version_id"],
            ["sla_policy_versions.id"],
            name="fk_sla_rules_policy_version",
            ondelete="CASCADE",
        ),
    )

    # 6. Assignments (asset scope only).
    op.create_table(
        "sla_policy_assignments",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.Integer(), nullable=False),
        sa.Column("policy_id", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.Integer(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.PrimaryKeyConstraint("id", name="sla_policy_assignments_pkey"),
        sa.UniqueConstraint(
            "organization_id",
            "asset_id",
            name="uq_sla_assignment_asset",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name="fk_sla_assignment_organization",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "asset_id"],
            ["assets.organization_id", "assets.id"],
            name="fk_sla_assignment_asset",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "policy_id"],
            ["sla_policies.organization_id", "sla_policies.id"],
            name="fk_sla_assignment_policy",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name="fk_sla_assignment_created_by",
            ondelete="NO ACTION",
        ),
    )

    # 7. Organization default pointer (composite, deferred).
    op.add_column(
        "organizations",
        sa.Column("default_sla_policy_id", sa.Integer(), nullable=True),
    )
    op.create_foreign_key(
        "fk_org_default_sla_policy",
        "organizations",
        "sla_policies",
        ["id", "default_sla_policy_id"],
        ["organization_id", "id"],
        ondelete="NO ACTION",
        deferrable=True,
        initially="DEFERRED",
    )

    # 8. Finding linkage columns.
    op.add_column(
        "findings",
        sa.Column("sla_policy_id", sa.Integer(), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("sla_policy_version_id", sa.Integer(), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("sla_rule_id", sa.Integer(), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("sla_rule_key", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("sla_evaluated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column(
            "sla_evaluation",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
    )
    op.create_foreign_key(
        "fk_findings_sla_policy",
        "findings",
        "sla_policies",
        ["organization_id", "sla_policy_id"],
        ["organization_id", "id"],
        ondelete="NO ACTION",
    )
    op.create_foreign_key(
        "fk_findings_sla_version",
        "findings",
        "sla_policy_versions",
        ["sla_policy_version_id"],
        ["id"],
        ondelete="NO ACTION",
    )
    op.create_foreign_key(
        "fk_findings_sla_rule",
        "findings",
        "sla_policy_rules",
        ["sla_rule_id"],
        ["id"],
        ondelete="NO ACTION",
    )

    # 9. Indexes (expression/partial indexes are hand-written on purpose).
    op.execute(
        "CREATE UNIQUE INDEX uq_sla_policies_org_name "
        "ON sla_policies (organization_id, lower(btrim(name))) "
        "WHERE archived_at IS NULL"
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_sla_versions_one_draft "
        "ON sla_policy_versions (policy_id) "
        "WHERE status = 'draft'"
    )
    op.create_index(
        "ix_sla_findings_sweep",
        "findings",
        ["organization_id", "due_date"],
        postgresql_where=sa.text(
            "due_date IS NOT NULL "
            "AND sla_alerted_at IS NULL "
            "AND status IN ('open','in_progress')"
        ),
    )
    op.create_index(
        "ix_sla_policies_org",
        "sla_policies",
        ["organization_id"],
        postgresql_where=sa.text("archived_at IS NULL"),
    )
    op.create_index(
        "ix_sla_versions_policy",
        "sla_policy_versions",
        ["policy_id"],
    )
    op.create_index(
        "ix_sla_rules_version_priority",
        "sla_policy_rules",
        ["policy_version_id", "priority"],
    )
    op.create_index(
        "ix_sla_assignments_asset",
        "sla_policy_assignments",
        ["organization_id", "asset_id"],
    )
    op.create_index(
        "ix_sla_assignments_policy",
        "sla_policy_assignments",
        ["organization_id", "policy_id"],
    )

    # 10. Seed the default policy per org (before immutability triggers).
    op.execute(SEED_SQL)

    # 11. Immutability triggers.
    op.execute(TRIGGER_SQL)


def downgrade() -> None:
    # Triggers and functions.
    op.execute("DROP TRIGGER IF EXISTS trg_sla_rules_immutable ON sla_policy_rules")
    op.execute(
        "DROP TRIGGER IF EXISTS trg_sla_versions_immutable ON sla_policy_versions"
    )
    op.execute("DROP FUNCTION IF EXISTS sla_rules_immutable()")
    op.execute("DROP FUNCTION IF EXISTS sla_versions_immutable()")

    # Indexes.
    for index_name in (
        "uq_sla_policies_org_name",
        "uq_sla_versions_one_draft",
        "ix_sla_findings_sweep",
        "ix_sla_policies_org",
        "ix_sla_versions_policy",
        "ix_sla_rules_version_priority",
        "ix_sla_assignments_asset",
        "ix_sla_assignments_policy",
    ):
        op.execute(f"DROP INDEX IF EXISTS {index_name}")

    # Finding linkage.
    op.drop_constraint("fk_findings_sla_rule", "findings", type_="foreignkey")
    op.drop_constraint("fk_findings_sla_version", "findings", type_="foreignkey")
    op.drop_constraint("fk_findings_sla_policy", "findings", type_="foreignkey")
    for column_name in (
        "sla_evaluation",
        "sla_evaluated_at",
        "sla_rule_key",
        "sla_rule_id",
        "sla_policy_version_id",
        "sla_policy_id",
    ):
        op.drop_column("findings", column_name)

    # Organization default pointer.
    op.drop_constraint(
        "fk_org_default_sla_policy",
        "organizations",
        type_="foreignkey",
    )
    op.drop_column("organizations", "default_sla_policy_id")

    # Tables (drop the circular FK before dropping versions).
    op.drop_table("sla_policy_assignments")
    op.drop_table("sla_policy_rules")
    op.drop_constraint(
        "fk_sla_policies_active_version",
        "sla_policies",
        type_="foreignkey",
    )
    op.drop_table("sla_policy_versions")
    op.drop_table("sla_policies")

    # Tenant-composite prerequisite.
    op.drop_constraint("uq_assets_org_id", "assets", type_="unique")
