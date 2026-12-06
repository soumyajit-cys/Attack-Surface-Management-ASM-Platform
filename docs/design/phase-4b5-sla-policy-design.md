# Phase 4b.5 — SLA Policy Architecture: Technical Design Document

**Status:** DESIGN ONLY. Not approved, not implemented.
**Round:** 3 (Technical Design Document)
**Repository:** `Attack-Surface-Management-ASM-Platform`
**Baseline:** branch `main`, HEAD `4c75ee92180ac5af6e67605e60fbea2900065351`, clean working tree.

Every statement below is labelled:

- **VERIFIED** — re-checked in this repository this round, with `file:line` where applicable.
- **PROPOSED** — an architectural recommendation requiring maintainer approval.
- **UNRESOLVED** — a decision not covered by the adopted inputs; must not be silently decided.

Where Round 2 is corrected, the correction is stated explicitly in §1.2.

---

## 1. Baseline verification and Decision Log

### 1.1 Baseline checks (VERIFIED)

| Check | Result |
|---|---|
| Branch | `main` |
| HEAD | `4c75ee92180ac5af6e67605e60fbea2900065351` (matches expected) |
| Working tree | clean (`git status --porcelain` empty) |
| Alembic head | `e7f8a9b0c1d2` (`backend/migrations/versions/20261115_0001-e7f8a9b0c1d2_phase4a_schema.py:17`) |
| Phase 4b.5 code | None. No policy/version/assignment/outbox tables or services exist. |
| Existing SLA columns | `findings.due_date` (`backend/models/finding.py:97`), `findings.sla_alerted_at` (`:117`) |
| Existing SLA config | `org_sla_config` (`backend/models/org_sla_config.py`), never read outside model/import/tests |
| Asset groups | Absent (no `asset_groups` table/column/model) |
| Breach outbox | Absent (no outbox/breach-event table/column anywhere) |
| DB triggers | None present (`pg_trigger` has only internal triggers) |
| `findings.created_at` | Exists, nullable in DB: `created_at|YES|timestamp with time zone` |
| `findings.first_seen_at` | Exists, nullable: `first_seen_at|YES|timestamp with time zone` |
| `assets` uniqueness | Only `assets_pkey (id)` and a non-unique `ix_assets_organization_id`; **no `UNIQUE(organization_id, id)`** |
| `findings` indexes | `findings_pkey`, `uq_findings_org_asset_dedupe`, `ix_findings_dedupe_key`, `ix_findings_organization_id`, `ix_findings_asset_id` (no `due_date` index in the inspected scratch DB; see caveat) |

**Database-inspection caveat (VERIFIED):** the local `scratch_p4b4` database has **no `alembic_version` table** and therefore is not a reliable migration-state reference. DDL claims below are taken from the migration source of truth (`backend/migrations/versions/...`), not from that database. The Phase 4a migration creates `ix_findings_org_status`, `ix_findings_org_assigned`, and `ix_findings_due_date` (`20261115_0001-e7f8a9b0c1d2_phase4a_schema.py:175-177`).

**No contradictions with Round 2 found that change conclusions.** Two refinements are adopted from the Round 3 inputs: `is_active` is removed in favour of `active_version_id IS NOT NULL`, and the optimistic-lock counter moves from the policy row to the draft version row.

### 1.2 Round 2 schema corrections adopted

1. **Tenant isolation at the database level.** Add `UNIQUE(organization_id, id)` to `assets` and `sla_policies`; use composite FKs for assignments and for `organizations.default_sla_policy_id`. *(VERIFIED: neither uniqueness exists today.)*
2. **No polymorphic scope.** Assignments use a real `asset_id` FK (`ON DELETE CASCADE`). Asset groups are deferred to a later phase and will get their own table/columns then.
3. **Circular FK resolved.** `sla_policies.active_version_id` is a **composite** FK `(id, active_version_id) → sla_policy_versions(policy_id, id)`, added after both tables exist and `DEFERRABLE INITIALLY DEFERRED`. The active pointer needs **no partial unique index**: it is a single-valued column on the policy row, so uniqueness is inherent. `is_active` is removed; a policy is active iff `active_version_id IS NOT NULL AND archived_at IS NULL`.
4. **Optimistic lock on the draft version row.** `edit_version` lives on `sla_policy_versions`, not `sla_policies`. This resolves the Round 2 inconsistency between the ordering and schema sections.
5. **No hard DELETE.** Policies use `archived_at`. Archiving is refused for the org default or any policy referenced by findings. The finding's `sla_evaluation` snapshot stores the matched rule's `duration_days` and `conditions`, so history survives.
6. **Published-version immutability.** Service guard on every rule/version write plus a DB trigger design; tests specified in §§12–13.
7. **Sweep index** as specified: `(organization_id, due_date)` partial on `due_date IS NOT NULL AND sla_alerted_at IS NULL AND status IN ('open','in_progress')`.
8. **Gap A** (future-only activation leaves existing findings with `NULL due_date`): handled by a one-time, audited backfill through the explicit recalculation path, with alert baselining. Not performed in the schema migration.
9. **Gap B** (`first_seen_at` nullable): anchor fallback is `COALESCE(first_seen_at, created_at, now())`. **VERIFIED:** both `first_seen_at` (`finding.py:77`) and `created_at` (`:119`) exist and are nullable in the DB. The Phase 4a backfill (`20261115_0001-...:181-190`) yields `NULL` when `first_seen_at` is `NULL`, confirming the gap.

### 1.3 Decision Log (PROPOSED, pending approval)

| # | Decision | Alternatives considered | Why alternatives rejected | Status |
|---|---|---|---|---|
| D1 | v1 conditions = **severity + category** only; reserved fields rejected at write time; category validated against one shared constant set | severity-only; all fields; server-side expression language | severity-only misses TLS/header/category policy; all fields ship conditions against unpopulated columns (criticality/exposure are constants; environment/type absent); expression language violates “no arbitrary scripting” | PROPOSED |
| D2 | Asset groups **deferred entirely** | build `asset_groups` + membership now; polymorphic scope | No group model exists; building it expands scope and the tenant/composite-FK surface. Deferring keeps v1 shippable and forward-compatible | PROPOSED |
| D3 | `org_sla_config` **never read**; table left in place; dropped in a later cleanup migration | keep as fallback; migrate and drop now | Reading two sources creates ambiguity; dropping now is destructive and unnecessary | PROPOSED |
| D4 | Default policy is a **hard invariant**: migration seeds a “Default” policy per org (7/14/30/90, no info rule); org creation seeds one; resolver falls back to constants with a warning log if the pointer is `NULL`; default cannot be deactivated or archived | nullable default + silent fallback; no default at all | Silent fallback hides misconfiguration; “no default” makes SLA behaviour unpredictable for new orgs | PROPOSED |
| D5 | Activation is **future-only**, plus an explicit async, bounded, audited admin recalculation job | immediate full recalculation; lazy recalculation | Immediate recalc is expensive, can emit retroactive breaches (forbidden by confirmed lifecycle input), and races the sweep; lazy recalc produces inconsistent views | PROPOSED |
| D6 | On recalculation: new due date in the future → clear `sla_alerted_at`; already past → set `sla_alerted_at = now()` (baseline, no retroactive alert) | always clear; always preserve | Always-clear would re-alert historical breaches; always-preserve would suppress legitimate future breaches | PROPOSED |
| D7 | Severity change: escalation → `due = min(existing_due, change_time + new_duration)`; downgrade → keep. Reopen → restart clock from reopen time and write a `FindingEvent` | always recalculate; never recalculate | Always-recalc can shorten deadlines on downgrade (surprising); never-recalc makes escalation toothless | PROPOSED |
| D8 | `accepted_risk`: retain `due_date`, exclude from breach sweeps via `ACTIONABLE_STATUSES`, no clock pause | exclude entirely; pause clock | Accepted risk is deferred real exposure (`RISK_BEARING_STATUSES`), not resolved; deleting its deadline loses the record | PROPOSED |
| D9 | Permission **`ORG_MANAGE`**; step-up on publish, activate, default change, assignment | `POLICY_MANAGE` (analyst-level) | **VERIFIED** `POLICY_MANAGE` is in `_ANALYST_PERMISSIONS` (`app/core/permissions.py:41-48`); SLA is a security-posture control and should be admin-only | PROPOSED |
| D10 | Stable `rule_key` UUID; findings store the evaluated snapshot | per-version row id only | Version-row ids change on every edit; a stable key makes cross-version history intelligible | PROPOSED |
| D11 | Conditions in JSONB with strict Pydantic validation (`extra="forbid"`, `schema_version`) | normalized condition rows | Conditions are read as a whole per rule and never queried individually; JSONB is simpler while validation stays strict | PROPOSED |
| D12 | Info severity: no SLA unless a rule explicitly defines one | implicit info SLA | Matches the existing `org_sla_config` shape (no info days) and the confirmed lifecycle input | PROPOSED |
| D13 | UTC only; `due = anchor + N*24h`; breach when `now > due_date` (strict) | business hours; local timezone | Business hours/DST adds a large subsystem; Celery and all timestamps are already UTC (`workers/celery_app.py:42-43`) | PROPOSED |

---

## 2. Condition allowlist and tri-state evaluation

### 2.1 Allowlist (PROPOSED)

| Field | Source | v1 status | Notes |
|---|---|---|---|
| `severity` | `findings.severity` NOT NULL (`finding.py:51`) | **Enabled** | Observed values: `critical`, `high`, `medium`, `low`, `info` |
| `category` | `findings.category` nullable (`:53`) | **Enabled** | Free-form today; centralize an allowed set (§2.2) |
| `cvss_score` | `findings.cvss_score` nullable (`:63`) | Reserved (reject at write) | Only CVE-enriched port findings |
| `cve_present` | derived from `findings.cve_ids` (`:61`) | Reserved | Only CVE-enriched findings |
| `confidence` | `findings.confidence` nullable (`:71`) | Reserved | Partial population only |
| `exposure` | `assets.exposure` (`asset.py:33`) | Reserved | Always `internet`; no edit API |
| `criticality` | `assets.criticality` (`asset.py:31`) | Reserved | Always `dev`; no edit API |
| `environment`, `asset_type` | absent | Unavailable | No columns exist |

### 2.2 Shared category constant set (PROPOSED)

Observed producer values: `network_exposure` (`services/findings/finding_engine.py:21`), `tls` (`:30`, `services/scanner/ssl_risk.py`), `security_headers` (`:39`, `services/scanner/header_scanner.py`), `vulnerability` (`:124`, `tasks/cve_tasks.py`), `email_security` (`scanner_modules/email_security.py`), `subdomain_takeover` (`scanner_modules/subdomain_takeover.py`), plus the upsert default `general` (`services/findings/upsert.py:52`).

PROPOSED: define `SLA_CATEGORIES` in one module and reference it from both schema validation and the rule-condition validator. Note **UNRESOLVED**: whether `general` and legacy `NULL` categories are selectable or treated as “unmatched”.

### 2.3 Condition document (PROPOSED)

```json
{
  "schema_version": 1,
  "conditions": [
    {"field": "severity", "op": "eq", "value": "critical"},
    {"field": "category", "op": "in", "value": ["tls", "network_exposure"]}
  ]
}
```

- `op` allowlist for v1: `eq`, `in`.
- `conditions` is an AND-list. An empty list means “match all” (the default fallback rule).
- Pydantic model uses `extra="forbid"` for the document, each condition, and reserved-field rejection.
- `value` types are validated per field (`severity`/`category` are strings or string lists).

### 2.4 Tri-state evaluation (PROPOSED)

Each condition evaluates to `True`, `False`, or `Unknown`. A rule matches **iff every condition is `True`**. `Unknown` never satisfies a rule.

| Condition A | Condition B | Rule match |
|---|---|---|
| True | True | **True** |
| True | False | False |
| True | Unknown | **False** (not Unknown) |
| False | anything | False |
| Unknown | anything | **False** |

`Unknown` is produced when the attribute is `NULL`/absent or not in the allowlist. This guarantees missing attributes cannot accidentally satisfy restrictive rules.

### 2.5 Evaluation pseudocode (PROPOSED)

```python
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

def eval_condition(cond, attrs) -> bool | None:
    value = attrs.get(cond.field)
    if value is None:
        return None                      # Unknown
    if cond.op == "eq":
        return value == cond.value
    if cond.op == "in":
        return value in cond.value
    return None                          # unknown operator -> Unknown

def rule_matches(rule, attrs) -> bool:
    results = [eval_condition(c, attrs) for c in rule.conditions]
    return all(r is True for r in results)

def evaluate(version, attrs) -> Rule | None:
    for rule in sorted(version.enabled_rules, key=lambda r: (r.priority, str(r.rule_key))):
        if rule_matches(rule, attrs):
            return rule
    return None                          # no rule -> no SLA

def due_date(anchor, rule) -> datetime | None:
    return None if rule is None else anchor + timedelta(days=rule.duration_days)
```

Anchor: `COALESCE(findings.first_seen_at, findings.created_at, now())` at the SQL/ORM boundary (**VERIFIED** both columns exist; both nullable).

---

## 3. Full DDL proposal (design text only — not executed)

All statements are **PROPOSED**. `gen_random_uuid()` is available on PostgreSQL 13+; the local server reports 18.3 (**VERIFIED**).

### 3.1 Tenant-composite prerequisites

```sql
ALTER TABLE assets
  ADD CONSTRAINT uq_assets_org_id UNIQUE (organization_id, id);
```

### 3.2 Policies

```sql
CREATE TABLE sla_policies (
    id                 serial PRIMARY KEY,
    organization_id    integer NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name               varchar(128) NOT NULL,
    description        text,
    active_version_id  integer,                 -- composite FK added in §3.4
    archived_at        timestamptz,
    created_by         integer REFERENCES users(id) ON DELETE SET NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_sla_policies_org_id   UNIQUE (organization_id, id),
    CONSTRAINT uq_sla_policies_org_name UNIQUE (organization_id, name)
);
```

**Justification for no `is_active`:** active state is fully represented by
`active_version_id IS NOT NULL AND archived_at IS NULL`. A second boolean would
be a second source of truth that can drift.

### 3.3 Versions

```sql
CREATE TABLE sla_policy_versions (
    id              serial PRIMARY KEY,
    policy_id       integer NOT NULL,
    version_number  integer NOT NULL,
    status          varchar(16) NOT NULL DEFAULT 'draft'
                    CHECK (status IN ('draft','published')),
    edit_version    integer NOT NULL DEFAULT 1,   -- optimistic lock (If-Match)
    notes           text,
    created_by      integer REFERENCES users(id) ON DELETE SET NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    published_at    timestamptz,
    CONSTRAINT uq_sla_versions_policy_row UNIQUE (policy_id, id),
    CONSTRAINT uq_sla_versions_number     UNIQUE (policy_id, version_number),
    CONSTRAINT fk_sla_versions_policy
        FOREIGN KEY (policy_id) REFERENCES sla_policies(id) ON DELETE CASCADE,
    CONSTRAINT ck_sla_versions_published
        CHECK ((status = 'draft'     AND published_at IS NULL)
            OR (status = 'published' AND published_at IS NOT NULL))
);

-- Exactly one draft per policy.
CREATE UNIQUE INDEX uq_sla_versions_one_draft
    ON sla_policy_versions (policy_id) WHERE status = 'draft';
```

### 3.4 Circular active-version pointer (composite, deferred)

```sql
ALTER TABLE sla_policies
  ADD CONSTRAINT fk_sla_policies_active_version
  FOREIGN KEY (id, active_version_id)
  REFERENCES sla_policy_versions (policy_id, id)
  DEFERRABLE INITIALLY DEFERRED;
```

This makes it impossible for a policy to point at another policy's version.
A `BEFORE INSERT OR UPDATE` trigger on `sla_policies` additionally requires the
target version to be `published` and not from an archived policy (**PROPOSED**;
the FK cannot express the status predicate).

### 3.5 Rules

```sql
CREATE TABLE sla_policy_rules (
    id                 serial PRIMARY KEY,
    policy_version_id  integer NOT NULL REFERENCES sla_policy_versions(id) ON DELETE CASCADE,
    rule_key           uuid NOT NULL DEFAULT gen_random_uuid(),
    priority           integer NOT NULL CHECK (priority >= 0),
    is_enabled         boolean NOT NULL DEFAULT true,
    duration_days      integer NOT NULL CHECK (duration_days > 0 AND duration_days <= 3650),
    conditions         jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_sla_rules_priority UNIQUE (policy_version_id, priority)
        DEFERRABLE INITIALLY IMMEDIATE,
    CONSTRAINT uq_sla_rules_key UNIQUE (policy_version_id, rule_key)
);
```

`uq_sla_rules_priority` is **deferrable** so an explicit reorder can rewrite all
priorities inside one transaction without transient collisions
(`SET CONSTRAINTS uq_sla_rules_priority DEFERRED`).

### 3.6 Assignments (asset scope only)

```sql
CREATE TABLE sla_policy_assignments (
    id               serial PRIMARY KEY,
    organization_id  integer NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    asset_id         integer NOT NULL,
    policy_id        integer NOT NULL,
    created_by       integer REFERENCES users(id) ON DELETE SET NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_sla_assignment_asset UNIQUE (organization_id, asset_id),
    CONSTRAINT fk_sla_assignment_asset
        FOREIGN KEY (organization_id, asset_id)
        REFERENCES assets (organization_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_sla_assignment_policy
        FOREIGN KEY (organization_id, policy_id)
        REFERENCES sla_policies (organization_id, id) ON DELETE CASCADE
);
```

The two composite FKs make a cross-tenant assignment impossible even if the
service layer has a bug. Group scope is deliberately absent (D2).

### 3.7 Organization default pointer

```sql
ALTER TABLE organizations ADD COLUMN default_sla_policy_id integer;

ALTER TABLE organizations
  ADD CONSTRAINT fk_org_default_sla_policy
  FOREIGN KEY (id, default_sla_policy_id)
  REFERENCES sla_policies (organization_id, id)
  DEFERRABLE INITIALLY DEFERRED;
```

The referencing pair `(organizations.id, organizations.default_sla_policy_id)`
binds the pointer to the organization's own id, so the default cannot belong to
another tenant. `NULL` is permitted only transiently (D4 enforces a seeded
default; the resolver still has a constant fallback).

### 3.8 Finding linkage

```sql
ALTER TABLE findings
  ADD COLUMN sla_policy_id         integer,
  ADD COLUMN sla_policy_version_id integer,
  ADD COLUMN sla_rule_id           integer,
  ADD COLUMN sla_rule_key          uuid,
  ADD COLUMN sla_evaluated_at      timestamptz,
  ADD COLUMN sla_evaluation        jsonb;

ALTER TABLE findings
  ADD CONSTRAINT fk_findings_sla_policy
      FOREIGN KEY (organization_id, sla_policy_id)
      REFERENCES sla_policies (organization_id, id) ON DELETE SET NULL,
  ADD CONSTRAINT fk_findings_sla_version
      FOREIGN KEY (sla_policy_version_id)
      REFERENCES sla_policy_versions (id) ON DELETE SET NULL,
  ADD CONSTRAINT fk_findings_sla_rule
      FOREIGN KEY (sla_rule_id)
      REFERENCES sla_policy_rules (id) ON DELETE SET NULL;
```

`sla_evaluation` shape (**PROPOSED**), always written when an evaluation occurs:

```json
{
  "schema_version": 1,
  "evaluated_at": "2026-12-06T12:00:00Z",
  "anchor": "2026-12-01T09:00:00Z",
  "anchor_source": "first_seen_at",
  "attributes": {"severity": "high", "category": "tls"},
  "policy_id": 12,
  "policy_version_id": 34,
  "rule_id": 56,
  "rule_key": "…uuid…",
  "priority": 20,
  "duration_days": 14,
  "conditions": {"schema_version": 1, "conditions": [{"field": "severity", "op": "eq", "value": "high"}]},
  "due_date": "2026-12-15T09:00:00Z",
  "matched": true
}
```

Storing `duration_days` and `conditions` means history survives even if the rule
row is later removed (and satisfies correction 5).

### 3.9 Immutability triggers

```sql
CREATE OR REPLACE FUNCTION sla_versions_immutable() RETURNS trigger AS $$
DECLARE
  old_status text;
BEGIN
  old_status := OLD.status;
  IF old_status = 'published' THEN
    RAISE EXCEPTION 'published SLA policy version % is immutable', OLD.id
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN COALESCE(NEW, OLD);
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_sla_versions_immutable
BEFORE UPDATE OR DELETE ON sla_policy_versions
FOR EACH ROW EXECUTE FUNCTION sla_versions_immutable();

CREATE OR REPLACE FUNCTION sla_rules_immutable() RETURNS trigger AS $$
DECLARE
  v_status text;
  v_id integer;
BEGIN
  IF TG_OP = 'DELETE' THEN v_id := OLD.policy_version_id;
  ELSE v_id := NEW.policy_version_id; END IF;

  SELECT status INTO v_status FROM sla_policy_versions WHERE id = v_id;
  IF v_status = 'published' THEN
    RAISE EXCEPTION 'rules of published SLA policy version % are immutable', v_id
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN COALESCE(NEW, OLD);
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_sla_rules_immutable
BEFORE INSERT OR UPDATE OR DELETE ON sla_policy_rules
FOR EACH ROW EXECUTE FUNCTION sla_rules_immutable();
```

Notes (**PROPOSED**):
- The version trigger allows the `draft → published` transition (it inspects `OLD.status`), then blocks all later writes.
- The rules trigger blocks inserts/updates/deletes once the parent version is published.
- Service-layer guards mirror both triggers so API errors are friendly; triggers are the last line of defence.
- Trigger design tests are listed in §12 (slice 1/2) and §13.

### 3.10 Indexes

```sql
CREATE INDEX ix_sla_findings_sweep
  ON findings (organization_id, due_date)
  WHERE due_date IS NOT NULL
    AND sla_alerted_at IS NULL
    AND status IN ('open','in_progress');

CREATE INDEX ix_sla_policies_org
  ON sla_policies (organization_id) WHERE archived_at IS NULL;

CREATE INDEX ix_sla_versions_policy       ON sla_policy_versions (policy_id);
CREATE INDEX ix_sla_rules_version_priority ON sla_policy_rules (policy_version_id, priority);
CREATE INDEX ix_sla_assignments_asset     ON sla_policy_assignments (organization_id, asset_id);
CREATE INDEX ix_sla_assignments_policy    ON sla_policy_assignments (organization_id, policy_id);
```

---

## 4. Migration plan

### 4.1 Revision and ordering (PROPOSED)

- New revision after `e7f8a9b0c1d2`.
- Order:
  1. `UNIQUE(organization_id, id)` on `assets`.
  2. Create `sla_policies` (without the circular FK).
  3. Create `sla_policy_versions`.
  4. Add the composite, deferred active-version FK.
  5. Create `sla_policy_rules`, `sla_policy_assignments`.
  6. Add `organizations.default_sla_policy_id` + composite FK.
  7. Add finding linkage columns + FKs.
  8. Create indexes.
  9. Create trigger functions/triggers.
  10. Seed data (§4.2).

### 4.2 Seeding (PROPOSED)

For each existing organization that has no default:

1. Insert `sla_policies` row named `Default` (handle the `UNIQUE(organization_id, name)` conflict idempotently).
2. Insert one `sla_policy_versions` row `status='published'`, `version_number=1`, `published_at=now()`.
3. Insert four rules, priorities `10/20/30/40`, `duration_days` `7/14/30/90`, conditions `severity eq critical|high|medium|low`, `is_enabled=true`. **No info rule** (D12).
4. Set `sla_policies.active_version_id` to the published version.
5. Set `organizations.default_sla_policy_id` to the policy.

Idempotency: `INSERT ... SELECT ... WHERE NOT EXISTS`, keyed by `(organization_id, name='Default')`, so re-running the migration after a partial failure does not duplicate.

### 4.3 Backfill of findings (Gap A)

**Not performed in the migration.** Existing findings keep `due_date = NULL` until the explicit recalculation job runs (§7.9). This is deliberate: the confirmed lifecycle input forbids retroactive breach notifications.

When the job runs, for each in-scope finding it computes the deadline from the anchor and:
- if `new_due > now` → set `due_date`, clear `sla_alerted_at`;
- else → set `due_date`, set `sla_alerted_at = now()` (baseline; no notification).

The job is audited (`sla_policy.recalculation_requested` / completion summary) and bounded in batches.

### 4.4 Downgrade story (PROPOSED, non-destructive at runtime)

Downgrade drops, in reverse order: finding linkage columns/FKs, org default column/FK, indexes, triggers/functions, assignments, rules, versions (after removing `active_version_id`), policies, and finally the `assets` uniqueness constraint. Because all seeded rows live in tables that are dropped, no application data is destroyed. The `org_sla_config` table is untouched (D3).

### 4.5 Populated-DB behaviour (PROPOSED)

- The migration only adds nullable columns/tables and inserts seed rows; it performs no `UPDATE findings` and no `DELETE`.
- The seed runs inside the migration transaction; a failure rolls the whole revision back (Alembic default) so a partially seeded org cannot exist.
- Large fleets: seeding is `O(organizations)` with four rule inserts each; acceptable. Finding backfill is deliberately **not** part of the migration to avoid a long lock.

---

## 5. Policy resolution and precedence

**PROPOSED** resolver, given `(organization_id, asset_id)`:

1. **Asset assignment** — `sla_policy_assignments` row for `(organization_id, asset_id)` whose policy is not archived and has `active_version_id IS NOT NULL`.
2. **Organization default** — `organizations.default_sla_policy_id`, if not archived and has an active version.
3. **Constant fallback** — platform defaults `critical=7, high=14, medium=30, low=90`, no info; log a warning (`sla_policy_missing_default`).

Tie-breaks:
- `uq_sla_assignment_asset` guarantees at most one asset assignment, so no ordering ambiguity.
- A policy without an active version or archived is skipped to the next precedence level (deterministic, documented).
- Group scope is not part of v1; when added it will slot between asset and default.

**Version pinning:** resolve the active version **once** per scan/job into an in-memory snapshot (`policy_id → version_id → ordered rules`). Never re-read version state per finding inside a loop, or versions could mix mid-run.

---

## 6. Evaluation integration points

### 6.1 Finding creation — discovery

**VERIFIED:** `tasks/discovery_tasks.py::_generate_and_persist_findings` calls `upsert_finding` at `:745`, passing `first_seen_at=datetime.now(timezone.utc)` at `:758`. There is no `due_date` argument and `upsert_finding` never writes it.

**PROPOSED:**
- Before the loop, resolve the policy snapshot for `scan.organization_id` + the asset once.
- For each finding, evaluate (`severity`, `category`) → rule → `due_date`; pass the SLA fields to `upsert_finding`.
- Extend `services/findings/upsert.py` so the **insert** `values` dict (`:46-61`) can include `due_date`, `sla_policy_id`, `sla_policy_version_id`, `sla_rule_id`, `sla_rule_key`, `sla_evaluated_at`, `sla_evaluation`.
- **Do not** add any SLA field to `update_set` (`:63-70`). This preserves the documented invariant (`upsert.py:33-37`) and is covered by `tests/v3/test_findings_phase4a.py::test_update_preserves_workflow_state` (`:54`).

### 6.2 Finding creation — CVE enrichment

**VERIFIED:** `tasks/cve_tasks.py::enrich_asset_findings` calls `upsert_finding` at `:85`, setting `cve_ids` (`:99`), `cvss_score` (`:100`), `source_module` (`:101`).

**PROPOSED:** resolve the policy snapshot once per task, compute `due_date` for each new finding, and pass the SLA fields on insert only. Enrichment can also raise `severity` on an existing finding; that flows through §6.4.

### 6.3 Rescan / upsert

**VERIFIED:** `upsert_finding` updates only `title, severity, category, description, recommendation, confidence, source_module, target_host, cve_ids, cvss_score` plus `last_seen_at`, `last_seen_scan_id`, `updated_at` (`upsert.py:63-70`). `due_date`/`sla_alerted_at` are untouched — the correct baseline.

**PROPOSED:** rescans must not reset deadlines. Severity changes are handled explicitly in §6.4, not by the generic update set.

### 6.4 Severity change

**PROPOSED** (D7): `SEVERITY_RANK = {info:0, low:1, medium:2, high:3, critical:4}`.
- On escalation (`new_rank > old_rank`): `new_due = min(existing_due, changed_at + new_duration)`; update `due_date`; write a `FindingEvent`.
- On downgrade: keep `existing_due`.
- If `existing_due IS NULL`: treat as a fresh evaluation (set from anchor).
- If no rule matches the new severity: keep the existing deadline (do not silently clear it) — **UNRESOLVED** to confirm.

### 6.5 Reopen

**VERIFIED:** the state machine allows `resolved→open` and `false_positive→open` (`services/findings/state_machine.py:21-28`). Reopening does not currently touch `due_date`, `sla_alerted_at`, or `resolved_at`.

**PROPOSED** (D7): on reopen, re-evaluate from the reopen timestamp (`anchor = reopened_at`), set `due_date`, clear `sla_alerted_at`, and write a `FindingEvent`. Note **UNRESOLVED**: the timeline endpoint documents only `status_change`, `assignment`, `comment` (`app/api/v1/findings.py:545-552`); adding an `sla_recalculated` event type requires a frontend/timeline decision, or should be recorded as a `status_change` comment.

### 6.6 PATCH and bulk status/assign

**VERIFIED:** PATCH allows only `status`, `assigned_to`, `justification` (`findings.py:258`), locks with `with_for_update()` (`:229`), requires `If-Match` (`:237-249`), bumps `version` (`:367`), and writes `FindingEvent` (`:312`, `:359`). Bulk equivalents are `services/findings/bulk.py::bulk_update_status` (`:198`) and `bulk_assign` (`:292`) with `with_for_update()` (`:104`), version bumps (`:262`, `:345`), and commit/rollback (`:285-288`, `:363-366`).

**PROPOSED:** hook reopen handling into the same transaction as the status change (single commit), so the status event and SLA recalculation cannot diverge. `accepted_risk` retains its deadline (D8); breach sweeps exclude it via `ACTIONABLE_STATUSES` (`services/findings/status_filters.py:19`).

### 6.7 Breach evaluation

**PROPOSED:** a new periodic task (e.g. `tasks.sla.evaluate_sla_breaches`) using the sweep index in §3.10, iterating tenants in bounded batches, enqueuing outbox rows (or dispatching after an atomic claim). It must never be invoked inline from the scan pipeline.

### 6.8 Recalculation job

**PROPOSED:** `tasks.sla.recalculate_sla_deadlines`, batched, idempotent, audited, with `due_date` + baselining per D5/D6 and §4.3.

### 6.9 Where NOT to integrate

Do not compute SLA in the read-only list/detail endpoints, the dashboard, or CSV/PDF exporters; those should read stored `due_date`/`sla_evaluation` so reads stay cheap and consistent.

---

## 7. Lifecycle contract

All operations are **PROPOSED** and transactional.

| Operation | Contract |
|---|---|
| **Create policy** | Insert `sla_policies` + version 1 (draft). Name unique per org. Audit `sla_policy.created`. |
| **Save draft** | Mutate rules on the draft version only; require `If-Match: <edit_version>`; bump `edit_version`. Publishing is not implicit. |
| **Reorder** | `PUT …/rules:reorder` with an ordered list of rule IDs that must be a permutation of the draft's rules. `SELECT … FOR UPDATE` on the version, `SET CONSTRAINTS uq_sla_rules_priority DEFERRED`, rewrite priorities (gaps of 10). Reject duplicates/omissions. |
| **Publish** | Validate (unique priorities, allowlisted conditions, `duration_days` bounds), set `status='published'`, `published_at=now()`. Frozen by trigger. Audit `sla_policy.version_published`. |
| **Activate** | Set `active_version_id` to a **published** version of the same policy (composite FK + trigger). Future-only (D5). Refuse if archived. Audit `sla_policy.activated`. |
| **Deactivate** | Set `active_version_id = NULL`. Refuse for the org default (D4). Audit `sla_policy.deactivated`. |
| **Rollback** | Re-activate an older published version; findings keep their own stored version/snapshot. Audit `sla_policy.activated` with `rollback=true`. |
| **Default change** | Update `organizations.default_sla_policy_id` to a non-archived policy with an active version in the same org. Atomic single-row update. Audit `sla_policy.default_changed`. |
| **Assignment replace** | Upsert `(organization_id, asset_id)`; verify asset and policy belong to the org (composite FKs enforce). Audit `sla_policy.assignment_changed`. |
| **Archive** | Set `archived_at`. Refuse if default or if `findings.sla_policy_id` references it. Audit `sla_policy.archived`. No hard delete. |
| **Recalculation job** | Explicit, audited, bounded. Future-only by default; baselines breaches (§4.3). Audit request + summary. |
| **Breach sweep** | Atomic claim + outbox; no DB write to `sla_alerted_at` outside the claim. |

**Activation recalculation:** future-only (D5). Alternatives rejected: immediate recalc (retroactive alerts, cost, races), lazy recalc (inconsistent views).

---

## 8. API contract (PROPOSED)

Base path: `/api/v1` (registered in `backend/app/api/v1/router.py`). Permissions per §1.3/D9. Step-up uses `require_step_up_dep()` (**VERIFIED** pattern at `organizations.py:38`, used at `:112`, `:255`, `:286`, `:398`).

| Method | Route | Permission | Step-up | Request | Response | Errors | Audit |
|---|---|---|---|---|---|---|---|
| GET | `/organizations/sla-policies` | `FINDING_READ` | no | `?include_archived=` | list | `403` | — |
| POST | `/organizations/sla-policies` | `ORG_MANAGE` | yes | `{name, description?}` | policy + draft | `409 sla_policy_name_conflict`, `422` | `sla_policy.created` |
| GET | `/organizations/sla-policies/{id}` | `FINDING_READ` | no | — | policy + versions | `404 sla_policy_not_found` | — |
| PATCH | `/organizations/sla-policies/{id}` | `ORG_MANAGE` | yes | `{name?, description?}` | policy | `409`, `422` | `sla_policy.updated` |
| POST | `/organizations/sla-policies/{id}/archive` | `ORG_MANAGE` | yes | — | policy | `409 sla_policy_is_default`, `409 sla_policy_referenced_by_findings` | `sla_policy.archived` |
| POST | `/organizations/sla-policies/{id}/versions` | `ORG_MANAGE` | yes | `{from_version_id?}` | draft | `409 sla_version_conflict` | `sla_policy.version_created` |
| GET | `/organizations/sla-policies/{id}/versions` | `FINDING_READ` | no | — | list | `404` | — |
| PUT | `/organizations/sla-policies/{id}/versions/{v}/rules` | `ORG_MANAGE` | yes | `{rules:[...]}` | draft | `409 sla_version_conflict`, `422 sla_invalid_condition`, `409 sla_priority_duplicate`, `409 sla_version_published_immutable` | `sla_policy.rules_updated` |
| PUT | `/organizations/sla-policies/{id}/versions/{v}/rules:reorder` | `ORG_MANAGE` | yes | `{ordered_rule_ids:[...]}` | draft | `422`, `409` | `sla_policy.rules_reordered` |
| POST | `/organizations/sla-policies/{id}/versions/{v}/publish` | `ORG_MANAGE` | yes | — | published version | `422 sla_no_rules?`, `409` | `sla_policy.version_published` |
| POST | `/organizations/sla-policies/{id}/activate` | `ORG_MANAGE` | yes | `{version_id}` | policy | `409 sla_not_published`, `409 sla_wrong_policy` | `sla_policy.activated` |
| POST | `/organizations/sla-policies/{id}/deactivate` | `ORG_MANAGE` | yes | — | policy | `409 sla_policy_is_default` | `sla_policy.deactivated` |
| PUT | `/organizations/sla-default-policy` | `ORG_MANAGE` | yes | `{policy_id}` | org | `409 sla_not_active`, `404` | `sla_policy.default_changed` |
| PUT | `/assets/{asset_id}/sla-policy` | `ORG_MANAGE` | yes | `{policy_id}` | assignment | `404`, `409 sla_cross_tenant_assignment` | `sla_policy.assignment_changed` |
| DELETE | `/assets/{asset_id}/sla-policy` | `ORG_MANAGE` | yes | — | 204 | `404` | `sla_policy.assignment_changed` |
| POST | `/organizations/sla-recalculation` | `ORG_MANAGE` | yes | `{dry_run?: bool}` | job id | `409 sla_recalculation_in_progress` | `sla_policy.recalculation_requested` |

Error envelope: reuse `app/core/errors.py` (`ValidationError`, `NotFoundError`, `ForbiddenError`) with the codes above. `If-Match` semantics mirror findings PATCH: missing → `428`, mismatch → `409 sla_version_conflict`. A successful draft mutation returns the new `edit_version` in the body and `ETag`.

Response schemas (PROPOSED): `SlaPolicyResponse` (id, organization_id, name, description, active_version_id, archived_at, created_at, updated_at), `SlaPolicyVersionResponse` (id, policy_id, version_number, status, edit_version, notes, published_at), `SlaRule` (id, rule_key, priority, is_enabled, duration_days, conditions), `SlaAssignmentResponse` (asset_id, policy_id).

Audit details must be viewer-safe (ids, counts, names), because `tests/v3/test_audit_call_sites.py` statically enforces key safety.

---

## 9. Tenant and concurrency design

### 9.1 Tenant isolation (PROPOSED)

- Every query filters `principal.organization_id`; no route accepts an org id from the client.
- Composite FKs make cross-tenant assignment/default pointers impossible at the DB level (§3.6, §3.7).
- Archive/activation validates the policy belongs to the caller's org.
- Findings linkage uses a composite `(organization_id, sla_policy_id)` FK.
- Breach sweep and recalculation are org-partitioned and batched.

### 9.2 Locks and atomic updates (PROPOSED)

| Contention | Mechanism |
|---|---|
| Two admins edit a draft | `If-Match: edit_version` + `SELECT … FOR UPDATE` on the version; mismatch → 409 |
| Concurrent reorder | Row lock + deferred unique constraint |
| Two publishes | Row lock; second sees `status='published'` → 409 |
| Activate vs archive | Row lock on policy; re-validate archived/status inside the transaction |
| Default change vs deactivate | Lock the policy and the org row; refuse deactivating the current default |
| Breach sweep duplicates | Atomic claim (`UPDATE … WHERE sla_alerted_at IS NULL … RETURNING`) or outbox claim with `FOR UPDATE SKIP LOCKED` |
| Recalculation vs sweep | Recalculation sets `sla_alerted_at` when baselining past deadlines, so the sweep cannot re-alert |
| Policy change during evaluation | Resolve version snapshot once per run; never mix versions |

### 9.3 Required cross-tenant tests (PROPOSED)

- Org A cannot read/update/archive Org B's policy (404, not 403, to avoid existence leaks).
- Org A cannot assign Org B's policy to its asset, nor set it as default.
- Org A's findings never reference Org B's policy/version/rule.
- Every new route appears in `tests/v3/test_tenant_matrix.py` route sets (completeness guard at `:291`) and in `tests/v3/test_rbac_matrix.py::EXPECTED` (`:64`, enforced at `:232`).

---

## 10. Integration with the Phase 4b breach-outbox design

**VERIFIED:** no outbox/breach-event/notification-key artifacts exist in the repository; `backend/services/alerts/alerting_service.py` provides integration-level state only (`last_triggered_at`, `last_error`, `last_error_at` at `:403-423`; `process_finding_alerts` at `:366`; `_record_delivery` at `:391`).

Because the prior outbox design is not committed, this section specifies **interface assumptions** (**PROPOSED**):

```
sla_breach_outbox
  id PK
  organization_id FK organizations ON DELETE CASCADE
  finding_id FK findings ON DELETE CASCADE
  policy_version_id, rule_id
  due_date timestamptz NOT NULL
  notification_key text NOT NULL UNIQUE     -- sha256(org:finding:due_date:version:rule_key)
  payload jsonb NOT NULL                    -- immutable snapshot for delivery
  status varchar CHECK IN ('pending','delivering','delivered','failed','suppressed')
  attempts int NOT NULL DEFAULT 0
  next_attempt_at timestamptz
  claimed_at timestamptz
  delivered_at timestamptz
  last_error text
  created_at timestamptz DEFAULT now()
```

Contract:
1. **Enqueue** occurs in the same transaction as the atomic claim of the finding, so DB state and outbox row succeed or fail together.
2. **Claim** uses `SELECT … FOR UPDATE SKIP LOCKED` + `UPDATE … SET status='delivering', claimed_at=now(), attempts=attempts+1 WHERE status='pending' AND next_attempt_at <= now() RETURNING …`.
3. **Deliver** reuses `process_finding_alerts(db, finding, asset)` (tenant-scoped integration load at `:353`); no new delivery transport.
4. **Dedupe** is enforced by `notification_key` uniqueness, not by `sla_alerted_at` alone.
5. **Failure** sets `status='failed'` with exponential `next_attempt_at`; exhausted attempts stay queryable for ops. No silent loss.
6. **Baselining** on recalculation (D6) sets `sla_alerted_at = now()` and does **not** enqueue, preventing retroactive alerts.

**UNRESOLVED:** whether the outbox is its own table (as above) or the previously discussed design; and whether delivery is inline-with-claim or a separate sender task. Both are compatible with this interface.

---

## 11. Frontend and docs impact

**VERIFIED current state:**
- `frontend/src/lib/types.ts::Finding` (`:14-33`) has `status`, `assigned_to`, `version`, `resolved_at`, `first_seen_at`; **no `due_date`/SLA fields**.
- `frontend/src/lib/api.ts` has `getFindings` (`:416`) and `getFinding` (`:436`); no mutation methods.
- `FindingDetail.tsx` renders first/last/resolved (`:189`, `:195`, `:201`); no due date.
- Findings list has no due-date column.
- `docs/API.md` and `docs/openapi.json` are generated; drift is enforced by `tests/v3/test_openapi_docs.py` via `make openapi` (`Makefile:79`).

**PROPOSED changes (design only):**
- `types.ts`: add `due_date?: string | null`, `sla_state?: 'ok'|'due_soon'|'overdue'|null`, optional policy/version/rule ids.
- `api.ts`: policy CRUD/version/publish/activate/default/assignment/recalculation client methods; findings list/detail types.
- `Findings.tsx` / `FindingDetail.tsx`: due-date display, overdue badge, time remaining; reuse badge-helper style from `lib/statusBadges.ts`.
- `Organizations.tsx` (or a new SLA settings page): policy list, rule editor, publish/activate, default selection, asset assignment.
- Dashboard: optional SLA summary card (read stored state only).
- `docs/API.md` + `docs/openapi.json`: regenerate via `make openapi`; register routes in `test_tenant_matrix.py` and `test_rbac_matrix.py::EXPECTED`.
- `docs/ARCHITECTURE.md`: document the resolver/precedence and outbox once approved.

---

## 12. Implementation slices

Each slice is independently mergeable and reversible.

### Slice 1 — Schema, models, migration (seed + triggers + indexes)
- **Files:** new `backend/models/sla_policy.py` (or split), `backend/models/__init__.py`, new migration after `e7f8a9b0c1d2`, `backend/models/finding.py`, `backend/models/organization.py`, `backend/models/asset.py` (uniqueness is migration-only).
- **Tests:** migration up/down on a scratch DB (pattern: `tests/v3/test_findings_migration_data.py:97,126,173`); schema-presence; unique/composite-FK enforcement; trigger immutability (published version/rule write raises); one-draft uniqueness; seed idempotency; `assets` composite uniqueness.
- **Acceptance:** `alembic upgrade head` then `downgrade -1` clean on a populated scratch DB; seeded default per org; no `UPDATE findings`.
- **Rollback:** drop the revision; no app code depends on it yet.

### Slice 2 — Policy CRUD, versioning, publish/activate/archive API
- **Files:** `backend/app/api/v1/sla_policies.py`, `router.py`, `backend/schemas/sla_policy.py`, `backend/services/findings/sla_config.py`, audit calls, matrix registrations, `docs/openapi.json`/`API.md`.
- **Tests:** CRUD, RBAC, step-up, `If-Match` 428/409, duplicate priority, invalid conditions, publish freeze, archive guards, tenant isolation, audit keys.
- **Acceptance:** routes in `EXPECTED` and tenant sets; `make openapi` clean; all guards enforced by both service and trigger.
- **Rollback:** remove router include; tables remain harmless.

### Slice 3 — Resolver + evaluation engine
- **Files:** `backend/services/findings/sla.py` (pure resolver/evaluator), tests.
- **Tests:** precedence, archived/version-less skipping, constant fallback, tri-state truth table, first-match by priority, disabled rules, gaps, deterministic tie-break, no-match → None, UTC `+N*24h`.
- **Acceptance:** pure functions, no DB in evaluator; 100% branch coverage of tri-state.
- **Rollback:** unused module removal.

### Slice 4 — Assignment + organization default
- **Files:** `sla_policies.py` routes, `services/findings/sla_config.py`, `schemas`, matrix entries.
- **Tests:** assignment replace/delete, cross-tenant rejection, default change, deactivate-default refusal, archive guards with findings reference.
- **Acceptance:** composite FKs prove isolation; audit entries present.
- **Rollback:** remove routes; data inert.

### Slice 5 — Finding integration (insert-only due dates, severity, reopen)
- **Files:** `services/findings/upsert.py`, `tasks/discovery_tasks.py`, `tasks/cve_tasks.py`, `app/api/v1/findings.py`, `services/findings/bulk.py`, `services/findings/state_machine.py` (or a helper), responses.
- **Tests:** insert sets due date; rescan preserves (`test_update_preserves_workflow_state`); severity escalation/downgrade; reopen restart; accepted_risk retained; PATCH/bulk events; version bumps; response fields.
- **Acceptance:** no SLA field enters `update_set`; single transaction for status + SLA event.
- **Rollback:** feature flag by env or revert commit; columns nullable.

### Slice 6 — Recalculation job + breach sweep/outbox
- **Files:** `backend/tasks/sla_tasks.py` (or `scheduler_tasks.py`), `workers/celery_app.py` (include/routes/beat), `BEAT_SCHEDULE`, outbox model/migration if approved, recurrence API.
- **Tests:** idempotent rerun, concurrent workers single-claim, baselining, no retroactive alert, retry/failure, dedupe by key, bounded batches, audit.
- **Acceptance:** duplicate tick → one notification; crash after send does not duplicate (outbox); failed delivery retried.
- **Rollback:** disable beat entry; outbox rows remain queryable.

### Slice 7 — Frontend + docs
- **Files:** `types.ts`, `api.ts`, `Findings.tsx`, `FindingDetail.tsx`, `Organizations.tsx`/new page, `statusBadges.ts`, `docs/API.md`, `docs/openapi.json`, `ARCHITECTURE.md`.
- **Tests:** Vitest for badges/due display/forms; `tsc`, eslint/prettier; OpenAPI drift test.
- **Acceptance:** `make check` green; no client-side SLA computation.
- **Rollback:** revert UI commit; API remains.

---

## 13. Test matrix mapped to slices

| Scenario | Slice | Type |
|---|---|---|
| Migration up/down on scratch DB, seeded defaults, idempotent seed | 1 | integration |
| Composite FK rejects cross-tenant asset/policy/default | 1 | DB |
| Trigger blocks writes to published version/rules | 1 | DB |
| One draft per policy | 1 | DB |
| Policy CRUD + name conflict | 2 | API |
| RBAC (`ORG_MANAGE`) + step-up enforced | 2 | API |
| `If-Match` missing → 428, stale → 409 | 2 | API |
| Duplicate priority rejected (schema + DB) | 2 | API/DB |
| Publish freezes; post-publish edit → 409 | 2 | API |
| Archive default/ref-by-findings refused | 2 | API |
| Precedence asset > default > constant | 3 | unit |
| Tri-state truth table incl. NULL | 3 | unit |
| First-match by ascending priority; disabled skipped; no match → None | 3 | unit |
| Exactly-at-deadline boundary (`now == due`) | 3/6 | unit |
| UTC `+N*24h`; DST independence | 3 | unit |
| Assignment replace/delete; cross-tenant reject | 4 | API/DB |
| Default change; deactivate-default refusal | 4 | API |
| Insert sets due date; rescan preserves | 5 | API/DB |
| Severity escalation/downgrade semantics | 5 | unit/API |
| Reopen restart + event | 5 | API |
| accepted_risk retained, excluded from sweep | 5/6 | API/DB |
| Duplicate sweep tick → one notification | 6 | task |
| Concurrent workers single claim | 6 | task |
| Notification failure/retry; dedupe key | 6 | task |
| Recalculation baselines past breaches | 6 | task |
| Tenant matrix route completeness | 2/4 | meta |
| RBAC matrix `EXPECTED` | 2/4 | meta |
| OpenAPI drift (`make openapi`) | 2/7 | meta |
| Audit call-site key safety | 2/4 | meta |
| Frontend due/overdue rendering, form validation | 7 | vitest |

Existing fixtures/patterns to reuse: `db`, `client`, `org_factory`, `auth_headers` (`tests/conftest.py:86,96,113,137`); `finding` fixture (`test_findings_phase4b1.py`); scratch-DB migration pattern (`test_findings_migration_data.py`); scheduler/idempotency (`test_scheduler.py`, `test_dispatch_idempotency.py`); tenant/RBAC matrices; `make check` fresh `scratch_check` DB.

---

## 14. Risks and remaining UNRESOLVED items

### 14.1 Risks (PROPOSED mitigations)

| Risk | Mitigation |
|---|---|
| Editing a published version corrupts history | DB triggers + service guard (slice 1/2) |
| Cross-tenant pointer/assignment | Composite FKs + tenant tests |
| Policy change silently rewrites live deadlines | Future-only activation; explicit recalculation |
| Retroactive breach notifications on backfill | Baseline `sla_alerted_at` when `new_due <= now` |
| Duplicate notifications across workers | Outbox + unique `notification_key` + atomic claim |
| Reorder transient unique collision | Deferrable unique + row lock |
| Version mixing mid-scan | Resolve snapshot once per run |
| `first_seen_at` NULL legacy rows | `COALESCE(first_seen_at, created_at, now())` |
| Category drift (free-form) | Shared `SLA_CATEGORIES` constant + validation |
| Unpopulated condition attributes | Reserved/rejected at write time |
| Long migration lock on large findings table | No finding backfill in migration |
| Timeline consumers break on new event type | Reuse `status_change` with comment, or extend timeline consciously |

### 14.2 UNRESOLVED (must be decided by the maintainer)

1. Whether `general` and legacy `NULL` categories are valid rule targets or treated as unmatched.
2. Whether an empty rule set may be published, or publish requires ≥1 rule.
3. Severity escalation when the new severity has **no** matching rule: keep existing deadline vs clear.
4. Reopen semantics for accepted-risk findings (reopen is not currently a permitted transition from `accepted_risk`).
5. Whether `sla_recalculated` is a new `FindingEvent.event_type` or a `status_change` comment (timeline/UI impact).
6. Recalculation scope: all findings vs actionable-only vs breached-only; and whether `dry_run` is required.
7. Outbox table shape and sender model (inline vs separate sender task) from the prior design.
8. Whether the breach notification is one-shot only or supports escalation/reminders (confirmed one-shot implies no reminders).
9. Whether assignment changes trigger recalculation of that asset's findings.
10. Whether archiving a policy should null existing findings' `sla_policy_id` (FK is `SET NULL`) or be refused if any references exist (currently refused per correction 5).
11. Step-up freshness window and whether read endpoints need any restriction.
12. Whether `docs/ARCHITECTURE.md`/`OPERATIONS.md` must be updated in the same PR as the schema.
13. Whether `org_sla_config` cleanup migration is part of this phase or a later one (D3 says later).
14. Whether policy names are user-visible identifiers and must be unique case-insensitively.

---

## Summary

This document records: (a) verified baseline facts and the adopted Round 2 corrections; (b) a 13-entry Decision Log with rejected alternatives; (c) the v1 condition allowlist and tri-state evaluation; (d) a complete DDL proposal with composite tenant FKs, a deferred circular active-version pointer, deferrable priority uniqueness, immutability triggers, and the partial sweep index; (e) a non-destructive migration and seed plan; (f) resolver precedence and exact finding-integration points; (g) lifecycle, API/RBAC, tenant/concurrency, outbox interface, frontend/docs, seven implementation slices, and a slice-mapped test matrix; (h) risks and 14 unresolved items.

**Decisions needing maintainer sign-off first:** D1 (condition scope), D2 (asset groups deferred), D4 (hard default invariant + seeding), D5/D6 (future-only activation and baselining), D7 (severity/reopen recalculation), D9 (permission = `ORG_MANAGE`), and the outbox interface (§10).

**STOP.** Design only. No implementation, no Phase 4b.6.
