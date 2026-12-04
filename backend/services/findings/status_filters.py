"""Central finding workflow status groups (Phase 4b.4).

Consumers must not invent their own status filters: the distinction between
``accepted_risk`` (real risk, consciously deferred) and ``false_positive``
(not a real issue) is a product decision that belongs in one place.

- ``ACTIONABLE_STATUSES``  -- work still to do.
- ``RISK_BEARING_STATUSES`` -- real exposure that should affect posture/risk.
- ``DISMISSED_STATUSES``   -- no longer actionable; historical only.
"""

from __future__ import annotations

from collections.abc import Iterable

from app.core.errors import ValidationError
from services.findings.state_machine import FindingStatus

ACTIONABLE_STATUSES: frozenset[str] = frozenset({
    FindingStatus.OPEN.value,
    FindingStatus.IN_PROGRESS.value,
})

RISK_BEARING_STATUSES: frozenset[str] = frozenset({
    FindingStatus.OPEN.value,
    FindingStatus.IN_PROGRESS.value,
    FindingStatus.ACCEPTED_RISK.value,
})

DISMISSED_STATUSES: frozenset[str] = frozenset({
    FindingStatus.RESOLVED.value,
    FindingStatus.FALSE_POSITIVE.value,
})

ALL_STATUSES: frozenset[str] = frozenset(status.value for status in FindingStatus)


def normalize_status_filter(
    values: Iterable[str] | None,
) -> list[str] | None:
    """Normalize a status filter that may be repeated or comma-separated.

    Accepts ``["open", "resolved"]`` and ``["open,resolved"]`` alike, trims
    blanks, de-duplicates while preserving order, and raises the standard
    422 ``validation_error`` for unknown statuses. Returns ``None`` when no
    usable value was supplied (meaning "all statuses").
    """
    if not values:
        return None

    expanded: list[str] = []
    for value in values:
        expanded.extend(
            part.strip() for part in str(value).split(",") if part.strip()
        )

    if not expanded:
        return None

    invalid = sorted({value for value in expanded if value not in ALL_STATUSES})
    if invalid:
        raise ValidationError(
            "Unknown finding status",
            code="validation_error",
            details={"statuses": invalid},
        )

    return list(dict.fromkeys(expanded))
