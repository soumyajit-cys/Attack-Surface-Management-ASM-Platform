"""New-organization SLA default seeding (Phase 4b.5, Slice 4).

Every organization creation path calls :func:`seed_default_sla_policy` in the
same transaction as the ``organizations`` insert, so a new tenant starts with
the same "Default" policy the Slice 1 migration seeds for existing tenants.

The sequence is deliberately immutability-trigger safe (Slice 1):

1. insert the policy,
2. insert the draft version,
3. insert the four rules while the version is still a draft,
4. publish the version (draft -> published is the one allowed transition),
5. point the policy at the published version,
6. point the organization at the policy.

Rule values come from ``FALLBACK_SLA_RULES`` so the seeded policy, the runtime
constant fallback and the migration ``SEED_SQL`` can never drift apart.

This function never commits: the caller's org-creation transaction owns the
commit, so a seeding failure rolls the organization back with it.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from models import Organization, SlaPolicy, SlaPolicyRule, SlaPolicyVersion
from services.findings.sla_config import FALLBACK_SLA_RULES, SCHEMA_VERSION

logger = logging.getLogger(__name__)

DEFAULT_POLICY_NAME = "Default"


def _severity_conditions(severity: str) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "conditions": [
            {"field": "severity", "op": "eq", "value": severity},
        ],
    }


def seed_default_sla_policy(
    db: Session,
    organization_id: int,
) -> SlaPolicy:
    """Create and publish the built-in "Default" policy for a new org.

    Idempotent: if the organization already points at a default policy, that
    policy is returned untouched. The policy/version/rule rows are created
    with ``created_by = NULL`` because they are platform-seeded rather than a
    user action.

    Raises ``LookupError`` when the organization does not exist. Database
    errors propagate to the caller, whose transaction must roll back.
    """
    organization = db.get(Organization, organization_id)
    if organization is None:
        raise LookupError(f"Organization {organization_id} does not exist")

    if organization.default_sla_policy_id is not None:
        existing = db.get(SlaPolicy, organization.default_sla_policy_id)
        if existing is not None:
            return existing

    policy = SlaPolicy(
        organization_id=organization_id,
        name=DEFAULT_POLICY_NAME,
        created_by=None,
    )
    db.add(policy)
    db.flush()

    version = SlaPolicyVersion(
        policy_id=policy.id,
        version_number=1,
        status="draft",
        edit_version=1,
        created_by=None,
    )
    db.add(version)
    db.flush()

    for severity, priority, duration_days in FALLBACK_SLA_RULES:
        db.add(
            SlaPolicyRule(
                policy_version_id=version.id,
                priority=priority,
                is_enabled=True,
                duration_days=duration_days,
                conditions=_severity_conditions(severity),
            )
        )
    db.flush()

    # Publish only after the rules exist: the Slice 1 triggers reject any rule
    # write against a published version, and freeze the version afterwards.
    version.status = "published"
    version.published_at = datetime.now(timezone.utc)
    db.flush()

    policy.active_version_id = version.id
    db.flush()

    organization.default_sla_policy_id = policy.id
    db.flush()

    logger.info(
        "sla_default_seeded organization_id=%s policy_id=%s version_id=%s",
        organization_id,
        policy.id,
        version.id,
    )
    return policy
