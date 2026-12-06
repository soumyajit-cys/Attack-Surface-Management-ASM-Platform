"""SLA policy models (Phase 4b.5, Slice 1).

Tables:
- ``sla_policies``          — tenant-owned policy container.
- ``sla_policy_versions``   — immutable once published.
- ``sla_policy_rules``      — thresholds/conditions for one version.
- ``sla_policy_assignments``— asset-scoped policy override.

The DDL lives in the Phase 4b.5 Alembic revision; this module mirrors it so
``Base.metadata`` (tests, autogenerate) stays in sync.
"""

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
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.sql import func

from models.base import Base


class SlaPolicy(Base):

    __tablename__ = "sla_policies"

    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "id",
            name="uq_sla_policies_org_id",
        ),
        CheckConstraint(
            "length(btrim(name)) > 0",
            name="ck_sla_policies_name_not_blank",
        ),
        Index(
            "uq_sla_policies_org_name",
            "organization_id",
            text("lower(btrim(name))"),
            unique=True,
            postgresql_where=text("archived_at IS NULL"),
        ),
        Index(
            "ix_sla_policies_org",
            "organization_id",
            postgresql_where=text("archived_at IS NULL"),
        ),
        ForeignKeyConstraint(
            ["id", "active_version_id"],
            ["sla_policy_versions.policy_id", "sla_policy_versions.id"],
            name="fk_sla_policies_active_version",
            use_alter=True,
            deferrable=True,
            initially="DEFERRED",
            ondelete="NO ACTION",
        ),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)

    organization_id = Column(
        Integer,
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
    )

    name = Column(String(128), nullable=False)

    description = Column(Text, nullable=True)

    active_version_id = Column(Integer, nullable=True)

    archived_at = Column(DateTime(timezone=True), nullable=True)

    created_by = Column(
        Integer,
        ForeignKey("users.id", ondelete="NO ACTION"),
        nullable=True,
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class SlaPolicyVersion(Base):

    __tablename__ = "sla_policy_versions"

    __table_args__ = (
        UniqueConstraint(
            "policy_id",
            "id",
            name="uq_sla_versions_policy_row",
        ),
        UniqueConstraint(
            "policy_id",
            "version_number",
            name="uq_sla_versions_number",
        ),
        CheckConstraint(
            "status IN ('draft', 'published')",
            name="ck_sla_versions_status",
        ),
        CheckConstraint(
            "((status = 'draft' AND published_at IS NULL) "
            "OR (status = 'published' AND published_at IS NOT NULL))",
            name="ck_sla_versions_published",
        ),
        Index("ix_sla_versions_policy", "policy_id"),
        Index(
            "uq_sla_versions_one_draft",
            "policy_id",
            unique=True,
            postgresql_where=text("status = 'draft'"),
        ),
    )

    id = Column(Integer, primary_key=True)

    policy_id = Column(
        Integer,
        ForeignKey("sla_policies.id", ondelete="CASCADE"),
        nullable=False,
    )

    version_number = Column(Integer, nullable=False)

    status = Column(String(16), nullable=False, server_default="draft")

    edit_version = Column(Integer, nullable=False, server_default="1")

    notes = Column(Text, nullable=True)

    created_by = Column(
        Integer,
        ForeignKey("users.id", ondelete="NO ACTION"),
        nullable=True,
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    published_at = Column(DateTime(timezone=True), nullable=True)


class SlaPolicyRule(Base):

    __tablename__ = "sla_policy_rules"

    __table_args__ = (
        UniqueConstraint(
            "policy_version_id",
            "priority",
            name="uq_sla_rules_priority",
            deferrable=True,
            initially="IMMEDIATE",
        ),
        UniqueConstraint(
            "policy_version_id",
            "rule_key",
            name="uq_sla_rules_key",
        ),
        CheckConstraint("priority >= 0", name="ck_sla_rules_priority_nonneg"),
        CheckConstraint(
            "duration_days > 0 AND duration_days <= 3650",
            name="ck_sla_rules_duration",
        ),
        Index("ix_sla_rules_version_priority", "policy_version_id", "priority"),
    )

    id = Column(Integer, primary_key=True)

    policy_version_id = Column(
        Integer,
        ForeignKey("sla_policy_versions.id", ondelete="CASCADE"),
        nullable=False,
    )

    rule_key = Column(
        UUID(as_uuid=True),
        nullable=False,
        server_default=text("gen_random_uuid()"),
    )

    priority = Column(Integer, nullable=False)

    is_enabled = Column(Boolean, nullable=False, server_default=text("true"))

    duration_days = Column(Integer, nullable=False)

    conditions = Column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class SlaPolicyAssignment(Base):

    __tablename__ = "sla_policy_assignments"

    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "asset_id",
            name="uq_sla_assignment_asset",
        ),
        ForeignKeyConstraint(
            ["organization_id", "asset_id"],
            ["assets.organization_id", "assets.id"],
            name="fk_sla_assignment_asset",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["organization_id", "policy_id"],
            ["sla_policies.organization_id", "sla_policies.id"],
            name="fk_sla_assignment_policy",
            ondelete="CASCADE",
        ),
        Index("ix_sla_assignments_asset", "organization_id", "asset_id"),
        Index("ix_sla_assignments_policy", "organization_id", "policy_id"),
    )

    id = Column(Integer, primary_key=True)

    organization_id = Column(
        Integer,
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
    )

    asset_id = Column(Integer, nullable=False)

    policy_id = Column(Integer, nullable=False)

    created_by = Column(
        Integer,
        ForeignKey("users.id", ondelete="NO ACTION"),
        nullable=True,
    )

    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )
