"""Finding state machine and workflow logic."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from app.core.errors import ForbiddenError, BadRequestError as ValidationError


class FindingStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"


# Transition table: from_status -> set of allowed to_statuses
TRANSITIONS: dict[str, set[str]] = {
    "open": {"in_progress", "resolved", "false_positive", "accepted_risk"},
    "in_progress": {"resolved", "false_positive", "accepted_risk", "open"},
    "resolved": {"open"},
    "false_positive": {"open"},
    "accepted_risk": {"open", "resolved"},
}

# Which permission is required for each target status
STATUS_PERMISSIONS: dict[str, str] = {
    "in_progress": "finding:triage",
    "resolved": "finding:triage",
    "false_positive": "finding:triage",
    "accepted_risk": "finding:accept_risk",
    "open": "finding:triage",
}


def validate_transition(current: str, target: str) -> None:
    """Raise ValidationError if transition is not allowed."""
    if current == target:
        return  # no-op
    allowed = TRANSITIONS.get(current, set())
    if target not in allowed:
        raise ValidationError(
            f"Invalid transition from '{current}' to '{target}'",
            code="invalid_transition",
        )


def requires_justification(target: str) -> bool:
    return target in ("false_positive", "accepted_risk")


def requires_approver(target: str) -> bool:
    return target == "accepted_risk"