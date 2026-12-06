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