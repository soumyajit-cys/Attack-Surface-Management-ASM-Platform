from sqlalchemy import (
    Column,
    Float,
    Integer,
    JSON,
    String,
    Text,
    ForeignKey,
    ForeignKeyConstraint,
    DateTime,
    Index,
    UniqueConstraint,
    text,
)

from sqlalchemy.dialects.postgresql import JSONB, UUID

from sqlalchemy.sql import func

from sqlalchemy.orm import relationship

from models.base import Base


class Finding(Base):

    __tablename__ = "findings"

    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "asset_id",
            "dedupe_key",
            name="uq_findings_org_asset_dedupe",
        ),
        ForeignKeyConstraint(
            ["organization_id", "sla_policy_id"],
            ["sla_policies.organization_id", "sla_policies.id"],
            name="fk_findings_sla_policy",
            ondelete="NO ACTION",
        ),
        Index(
            "ix_sla_findings_sweep",
            "organization_id",
            "due_date",
            postgresql_where=text(
                "due_date IS NOT NULL "
                "AND sla_alerted_at IS NULL "
                "AND status IN ('open','in_progress')"
            ),
        ),
        # Phase 4b.5 Slice 5: partial indexes backing the SLA FK columns so
        # policy version/rule deletes and joins do not scan the findings heap.
        Index(
            "ix_findings_org_sla_policy",
            "organization_id",
            "sla_policy_id",
            postgresql_where=text("sla_policy_id IS NOT NULL"),
        ),
        Index(
            "ix_findings_sla_version",
            "sla_policy_version_id",
            postgresql_where=text("sla_policy_version_id IS NOT NULL"),
        ),
        Index(
            "ix_findings_sla_rule",
            "sla_rule_id",
            postgresql_where=text("sla_rule_id IS NOT NULL"),
        ),
    )

    id = Column(Integer, primary_key=True)

    organization_id = Column(
        Integer,
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    asset_id = Column(
        Integer,
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    title = Column(String, nullable=False)

    severity = Column(String, nullable=False)

    category = Column(String)

    description = Column(Text)

    recommendation = Column(Text)

    # CVE enrichment (OSV.dev): matched CVE IDs + highest CVSS base score.
    # Populated by tasks.cve_tasks.enrich_asset_findings; NULL until enriched.
    cve_ids = Column(JSON, nullable=True)

    cvss_score = Column(Float, nullable=True)

    # Stable dedupe key for rescan deduplication (e.g. "email_security:spf_missing").
    # Rescans update the existing finding by dedupe_key instead of creating a
    # duplicate. Populated by discovery/scanner modules at finding creation.
    dedupe_key = Column(String, nullable=True, index=True)

    # Confidence score (0.0-1.0) for fingerprint-derived findings.
    confidence = Column(Float, nullable=True)

    source_module = Column(String, nullable=True)

    target_host = Column(String, nullable=True)

    first_seen_at = Column(DateTime(timezone=True), nullable=True)

    last_seen_at = Column(DateTime(timezone=True), nullable=True)

    last_seen_scan_id = Column(
        Integer,
        ForeignKey("scan_history.id", ondelete="SET NULL"),
        nullable=True,
    )

    version = Column(Integer, server_default="1", nullable=False)

    status = Column(String, server_default="open", nullable=False)

    assigned_to = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    due_date = Column(DateTime(timezone=True), nullable=True)

    resolved_at = Column(DateTime(timezone=True), nullable=True)

    resolved_by = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    suppression_reason = Column(Text, nullable=True)

    suppressed_by = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    suppressed_until = Column(DateTime(timezone=True), nullable=True)

    sla_alerted_at = Column(DateTime(timezone=True), nullable=True)

    # Phase 4b.5 SLA linkage. All columns are nullable so existing findings
    # keep NULL until an explicit evaluation/recalculation writes them.
    sla_policy_id = Column(Integer, nullable=True)

    sla_policy_version_id = Column(
        Integer,
        ForeignKey("sla_policy_versions.id", ondelete="NO ACTION"),
        nullable=True,
    )

    sla_rule_id = Column(
        Integer,
        ForeignKey("sla_policy_rules.id", ondelete="NO ACTION"),
        nullable=True,
    )

    sla_rule_key = Column(UUID(as_uuid=True), nullable=True)

    sla_evaluated_at = Column(DateTime(timezone=True), nullable=True)

    sla_evaluation = Column(JSONB, nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )

    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now()
    )

    organization = relationship(
        "Organization",
        back_populates="findings"
    )

    asset = relationship(
        "Asset",
        back_populates="findings"
    )