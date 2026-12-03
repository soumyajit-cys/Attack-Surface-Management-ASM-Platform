"""Pydantic models for bulk finding operations (Phase 4b.3).

Bulk requests are strictly typed and bounded. Unknown fields -- including
client-supplied audit identity/timestamp fields such as ``user_id``,
``organization_id``, ``event_type``, ``created_at`` or ``finding_id`` -- are
rejected by ``extra="forbid"``. Every item carries the expected optimistic
version so a stale batch cannot silently overwrite newer workflow state.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator

from services.findings.state_machine import FindingStatus

MAX_BULK_ITEMS = 100
MAX_JUSTIFICATION_LENGTH = 5000

_STRICT = ConfigDict(extra="forbid")


class BulkFindingItem(BaseModel):
    """One finding + the version the caller believes is current."""

    model_config = _STRICT

    id: int = Field(gt=0)
    version: int = Field(gt=0)


class BulkStatusRequest(BaseModel):
    """Apply one target status to a bounded batch of findings."""

    model_config = _STRICT

    items: list[BulkFindingItem] = Field(
        min_length=1, max_length=MAX_BULK_ITEMS
    )
    status: FindingStatus
    justification: str | None = Field(
        default=None, max_length=MAX_JUSTIFICATION_LENGTH
    )

    @field_validator("justification", mode="before")
    @classmethod
    def _trim_justification(cls, value: object) -> object:
        if isinstance(value, str):
            trimmed = value.strip()
            return trimmed or None
        return value


class BulkAssignRequest(BaseModel):
    """Assign (or unassign, with ``null``) a bounded batch of findings."""

    model_config = _STRICT

    items: list[BulkFindingItem] = Field(
        min_length=1, max_length=MAX_BULK_ITEMS
    )
    assigned_to: int | None = Field(default=None, gt=0)


class BulkResultItem(BaseModel):
    """Post-mutation state for one finding in a bulk response."""

    id: int
    version: int
    status: FindingStatus
    assigned_to: int | None
    changed: bool


class BulkResponse(BaseModel):
    """All-or-nothing bulk result, ordered by ascending finding id."""

    updated_count: int
    items: list[BulkResultItem]
