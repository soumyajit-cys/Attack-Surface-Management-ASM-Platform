"""Pydantic request/response models for the SLA policy API (Slice 2)."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class SlaRuleInput(BaseModel):
    """One threshold rule in a draft-rule replacement payload."""

    model_config = ConfigDict(extra="forbid")

    rule_key: UUID | None = None
    priority: int = Field(ge=0, le=2_000_000_000)
    is_enabled: bool = True
    duration_days: int = Field(ge=1, le=3650)
    # Validated by services.findings.sla_config.validate_conditions so the
    # API can return the documented ``sla_invalid_condition`` code.
    conditions: dict[str, Any]


class SlaRulesPutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rules: list[SlaRuleInput]


class SlaReorderRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ordered_rule_ids: list[int]


class SlaPolicyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)


class SlaPolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)


class SlaVersionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_version_id: int | None = None
    notes: str | None = Field(default=None, max_length=2000)


class SlaVersionUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    notes: str | None = Field(default=None, max_length=2000)


class SlaActivateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version_id: int


class SlaDefaultPolicyRequest(BaseModel):
    """Set the organization's default SLA policy."""

    model_config = ConfigDict(extra="forbid")

    policy_id: int


class SlaDefaultPolicyResponse(BaseModel):
    organization_id: int
    default_sla_policy_id: int


class SlaAssignmentRequest(BaseModel):
    """Replace an asset's SLA policy assignment."""

    model_config = ConfigDict(extra="forbid")

    policy_id: int


class SlaAssignmentResponse(BaseModel):
    asset_id: int
    policy_id: int


class SlaRuleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_key: UUID
    priority: int
    is_enabled: bool
    duration_days: int
    conditions: dict[str, Any]


class SlaPolicyVersionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    policy_id: int
    version_number: int
    status: str
    edit_version: int
    notes: str | None
    published_at: datetime | None
    created_at: datetime


class SlaPolicyVersionDetailResponse(SlaPolicyVersionResponse):
    rules: list[SlaRuleResponse]


class SlaPolicyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    name: str
    description: str | None
    active_version_id: int | None
    archived_at: datetime | None
    created_at: datetime
    updated_at: datetime
    # Presentation metadata (Slice 7); computed with grouped queries so a
    # list response never becomes N+1.
    is_default: bool = False
    archived: bool = False
    active_version_number: int | None = None
    has_draft: bool = False
    assignment_count: int = 0


class SlaPolicyDetailResponse(SlaPolicyResponse):
    versions: list[SlaPolicyVersionResponse]


class SlaPolicyCreatedResponse(BaseModel):
    policy: SlaPolicyResponse
    draft: SlaPolicyVersionResponse
