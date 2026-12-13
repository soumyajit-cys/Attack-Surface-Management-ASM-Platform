"""Request/response models for the SLA recalculation API (Phase 4b.5, Slice 6)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class SlaRecalculationRequest(BaseModel):
    """One backfill/recalculation request (optionally scoped)."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["backfill", "recalculate"]
    dry_run: bool = False
    asset_id: int | None = Field(default=None, ge=1)
    policy_id: int | None = Field(default=None, ge=1)


class SlaRecalculationResponse(BaseModel):
    """Run record returned by POST (202) and GET (status + counts)."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    organization_id: int
    mode: str
    status: str
    dry_run: bool
    asset_id: int | None
    policy_id: int | None
    cursor_finding_id: int | None
    batch_size: int
    scanned: int
    would_set: int
    would_change: int
    would_baseline: int
    unchanged: int
    ineligible: int
    snapshot_severity_drift: int
    written: int
    baselined: int
    error_detail: str | None
    requested_by: int | None
    requested_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
