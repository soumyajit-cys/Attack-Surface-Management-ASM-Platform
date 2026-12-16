"""Pure SLA condition constants and validation (Phase 4b.5, Slice 2).

This module is deliberately free of database access, resolvers and evaluation
logic. It is the single shared source for the v1 condition allowlist used by
the policy API (write-time validation) and, later, the resolver/evaluator.

v1 conditions support ``severity`` and ``category`` only. Every other field --
including the reserved but currently unpopulated ``cvss_score``,
``cve_present``, ``confidence``, ``exposure`` and ``criticality`` -- is
rejected at write time. A NULL/absent category is never selectable and
evaluates as *Unknown* in the tri-state evaluator.
"""

from __future__ import annotations

from typing import Any, NoReturn

SCHEMA_VERSION = 1

#: A provided deadline within this window is surfaced as ``due_soon``. The
#: threshold is a presentation concern only; breach detection stays strict
#: (``now > due_date``). Shared by the API/UI so both agree on the boundary.
SLA_DUE_SOON_HOURS = 48

SLA_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})

# The shared category allowlist: the six v1 generator categories plus the
# upsert default ("general"). Other producer values (``exposed_service``,
# ``unknown`` and technology-fingerprint categories) are intentionally not
# selectable in v1 conditions by maintainer decision.
SLA_CATEGORIES = frozenset(
    {
        "network_exposure",
        "tls",
        "security_headers",
        "vulnerability",
        "email_security",
        "subdomain_takeover",
        "general",
    }
)

# Built-in fallback when an organization has no usable default policy.
# Mirrors the Slice 1 seeded "Default" policy exactly: priorities 10/20/30/40
# and durations 7/14/30/90 for critical/high/medium/low, with no ``info`` rule.
FALLBACK_SLA_RULES: tuple[tuple[str, int, int], ...] = (
    ("critical", 10, 7),
    ("high", 20, 14),
    ("medium", 30, 30),
    ("low", 40, 90),
)
FALLBACK_SLA_DURATION_DAYS: dict[str, int] = {
    severity: days for severity, _priority, days in FALLBACK_SLA_RULES
}

ALLOWED_CONDITION_FIELDS = frozenset({"severity", "category"})
ALLOWED_CONDITION_OPERATORS = frozenset({"eq", "in"})
RESERVED_CONDITION_FIELDS = frozenset(
    {
        "cvss_score",
        "cve_present",
        "confidence",
        "exposure",
        "criticality",
    }
)

_CONDITION_DOCUMENT_KEYS = frozenset({"schema_version", "conditions"})
_CONDITION_KEYS = frozenset({"field", "op", "value"})


class ConditionValidationError(ValueError):
    """A condition document failed write-time validation."""


def _fail(message: str) -> NoReturn:
    raise ConditionValidationError(message)


def _validate_value(field: str, op: str, value: Any) -> None:
    allowed = SLA_SEVERITIES if field == "severity" else SLA_CATEGORIES
    if op == "eq":
        if not isinstance(value, str) or not value:
            _fail(f"condition value for {field} eq must be a non-empty string")
        if value not in allowed:
            _fail(f"invalid {field} value: {value!r}")
        return

    # op == "in"
    if not isinstance(value, list) or not value:
        _fail(f"condition value for {field} in must be a non-empty list")
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not item:
            _fail(f"condition value for {field} in must contain strings")
        if item not in allowed:
            _fail(f"invalid {field} value: {item!r}")
        if item in seen:
            _fail(f"duplicate {field} value: {item!r}")
        seen.add(item)


def validate_conditions(document: Any) -> dict[str, Any]:
    """Return a normalized condition document or raise.

    The accepted shape is::

        {"schema_version": 1,
         "conditions": [{"field": "severity", "op": "eq", "value": "high"}]}

    ``conditions`` may be empty (match-all fallback rule). Unknown keys,
    unknown fields, unknown operators, reserved fields, invalid categories
    and invalid severity values are all rejected.
    """
    if not isinstance(document, dict):
        _fail("conditions must be an object")

    extra = set(document) - _CONDITION_DOCUMENT_KEYS
    if extra:
        _fail(f"unknown condition document fields: {sorted(extra)}")
    missing = _CONDITION_DOCUMENT_KEYS - set(document)
    if missing:
        _fail(f"missing condition document fields: {sorted(missing)}")

    schema_version = document["schema_version"]
    if isinstance(schema_version, bool) or not isinstance(schema_version, int):
        _fail("schema_version must be the integer 1")
    if schema_version != SCHEMA_VERSION:
        _fail(f"unsupported schema_version: {schema_version!r}")

    conditions = document["conditions"]
    if not isinstance(conditions, list):
        _fail("conditions must be a list")

    normalized: list[dict[str, Any]] = []
    for index, condition in enumerate(conditions):
        if not isinstance(condition, dict):
            _fail(f"condition {index} must be an object")

        extra = set(condition) - _CONDITION_KEYS
        if extra:
            _fail(f"condition {index} has unknown fields: {sorted(extra)}")
        missing = _CONDITION_KEYS - set(condition)
        if missing:
            _fail(f"condition {index} is missing fields: {sorted(missing)}")

        field = condition["field"]
        op = condition["op"]
        value = condition["value"]

        if field in RESERVED_CONDITION_FIELDS:
            _fail(f"condition field {field!r} is reserved in v1")
        if field not in ALLOWED_CONDITION_FIELDS:
            _fail(f"unknown condition field: {field!r}")
        if op not in ALLOWED_CONDITION_OPERATORS:
            _fail(f"unknown condition operator: {op!r}")

        _validate_value(field, op, value)
        normalized.append({"field": field, "op": op, "value": value})

    return {"schema_version": SCHEMA_VERSION, "conditions": normalized}
