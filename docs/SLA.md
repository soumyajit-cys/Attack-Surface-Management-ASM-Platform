# SLA policies

SentinelASM Phase 4b.5 turns the legacy single `findings.due_date` column into
a policy-driven SLA clock. This document describes the concepts, evaluation
rules, operator runbook and the known limitations of the current slice. The
authoritative route/schema reference is [`API.md`](API.md); the design
rationale lives in
[`design/phase-4b5-sla-policy-design.md`](design/phase4b5-sla-policy-design.md).

## 1. Concepts and glossary

| Term | Meaning |
|---|---|
| **Policy** | An organization-scoped, named container for rule versions. A policy can be the organization default, assigned to specific assets, or unused. |
| **Version** | An immutable snapshot of a policy's rules. Versions are `draft`, `published` or `archived` (archive is policy-level in v1). Exactly one version can be *active* per policy; a policy with no active version resolves to nothing. |
| **Rule** | One priority-ordered row in a version: a condition document, an enabled flag and a whole number of days. |
| **Condition document** | `{"schema_version": 1, "conditions": [{"field": "severity", "op": "in", "value": ["high", "critical"]}]}`. v1 supports `severity` and `category` only, with `eq`/`in` operators. |
| **Assignment** | A per-asset override pointing at a policy. At most one per asset. |
| **Default policy** | The organization's fallback policy, used by every asset without an assignment. |
| **Pinned snapshot** | The `findings.sla_evaluation` JSON copy of the resolved policy/version/rule at evaluation time. Later policy edits never rewrite it. |
| **Deadline** | `findings.due_date`: the anchor plus the matched rule's duration. |
| **SLA state** | Presentation-only classification (`not_evaluated`, `no_sla`, `inactive`, `overdue`, `due_soon`, `on_track`) derived from stored columns. |
| **Backfill** | Evaluating findings that have never been evaluated (`sla_evaluated_at IS NULL`). |
| **Recalculation** | Re-evaluating findings that already have a snapshot, using current policy resolution. |

## 2. Rule evaluation

Evaluation is **tri-state**: each condition is `True`, `False` or `Unknown`.

- A field that is `NULL` or outside the v1 allowlist evaluates to `Unknown`.
- `eq` compares one value; `in` requires the condition value to be a list.
- A rule matches only when **every** condition is `True`. `Unknown` never
  matches, so an unknown category cannot accidentally inherit a broad rule.
- Empty `conditions` is vacuously true: the rule **matches everything**. It
  shadows every enabled rule below it (higher priority number). The UI warns
  about this but does not block it; the backend remains authoritative.
- Disabled rules (`is_enabled = false`) are skipped entirely, even if they
  would match.
- The first matching enabled rule wins, ordered by `priority` ascending and
  then `rule_key` ascending as a deterministic tie-break.
- No matching rule means **no deadline** (`due_at = NULL`), not a fallback to
  another rule. The fallback applies only when no usable policy is resolved at
  all (section 3).

Users with `finding:read` can view policies, versions and rules. Mutations
require `org:manage` plus a fresh step-up authentication.

## 3. Resolution precedence and the constant fallback

For each asset, the effective policy is resolved in this order:

1. **`asset_assignment`** — the policy assigned directly to the asset.
2. **`org_default`** — the organization's default policy.
3. **`fallback_constants`** — the built-in durations in
   `services/findings/sla_config.py`.

A candidate is skipped (and logged) when it is archived, has no active
version, or its active version is not published. Skipping falls through to the
next source. The fallback constants are:

| Severity | Days |
|---|---|
| critical | 7 |
| high | 14 |
| medium | 30 |
| low | 90 |
| info | no deadline |

The asset detail endpoint reports both the effective policy and the raw
assignment pointer so operators can distinguish an explicit override from a
default.

## 4. Time semantics

- All stored timestamps are **UTC**. Database columns are `timestamp with
  time zone`; API responses serialize ISO-8601 with `Z`/`+00:00`.
- The clock starts at the **anchor**: `COALESCE(first_seen_at, created_at,
  now())`, with the chosen column recorded as `anchor_source`.
- `due_at = anchor + duration_days × 24 hours`. This is a fixed duration, not
  a calendar date; there is no working-day or business-calendar logic.
- Breach is **strict**: `now > due_at`. A deadline exactly equal to `now` is
  not overdue.
- `sla_state` uses one request-scoped `now`:
  - no `due_date` and no `sla_evaluated_at` → `not_evaluated`;
  - no `due_date` but a snapshot exists → `no_sla`;
  - status not in `ACTIONABLE_STATUSES` (`open`, `in_progress`) → `inactive`;
  - `now > due_date` → `overdue`;
  - due within `SLA_DUE_SOON_HOURS` (48) → `due_soon`;
  - otherwise → `on_track`.
- `inactive` is deliberately checked before `overdue`: a resolved,
  false-positive or accepted-risk finding keeps its historical deadline but is
  never presented as overdue.

## 5. Finding lifecycle

| Event | Clock behaviour |
|---|---|
| **Insert / discovery** | Resolve the asset's policy, evaluate, and pin the snapshot + `due_date` + `sla_evaluated_at`. |
| **Rescan / upsert** | Refresh `last_seen_at`; **never move the original anchor** or the deadline. The snapshot stays pinned. |
| **Reopen** (`resolved`/`false_positive` → `open`) | Clear `sla_alerted_at`, restart the clock from `now`, and record an `sla_change` event. |
| **Severity escalation** | Re-evaluate using the current policy; the new deadline is `min(existing_due, recomputed_due)`, so escalation can shorten but never lengthen a deadline. |
| **Severity downgrade** | Keep the existing deadline and snapshot. |
| **`accepted_risk`** | Keeps the stored deadline as historical data; the state becomes `inactive`. No clock movement. |

Clock changes are stored as `FindingEvent` rows with `event_type =
"sla_change"`. The comment is a JSON object with stable keys (`reason`,
`old_due_date`, `new_due_date`, old/new policy and version ids). The UI parses
it defensively and falls back to the raw text if the JSON is invalid.

## 6. Future-only changes

Publishing, activating, deactivating, archiving, setting a default and
assigning a policy affect **findings evaluated from now on**. Existing
deadlines keep their pinned snapshots. To move existing findings, run a
recalculation (section 7). Every confirmation dialog in the UI states this.

Activating an older published version is the supported rollback path; it is
treated the same as any other activation (future-only).

## 7. Recalculation and backfill

Two modes:

- **Backfill** targets `sla_evaluated_at IS NULL` and fills in deadlines for
  pre-existing findings. It reuses the stored/derived anchor
  (`first_seen_at`/`created_at`) rather than "now", so historical findings get
  realistic deadlines.
- **Recalculate** re-evaluates findings that already have a snapshot against
  current resolution. Deadlines can therefore **lengthen or shorten**; the
  response counts `would_change` so operators see the impact before running.

Both modes can be scoped to one policy or one asset. A run is a tenant-scoped
row with a keyset cursor and counters, processed in batches by the Celery
task. The API creates the run and returns `202`; processing happens in the
worker.

**Dry run**: `dry_run=true` computes and reports the same counts without
writing findings or events. The UI's **Preview** button always sends
`dry_run=true`; **Run** is enabled only after a completed preview with
identical parameters.

**Alert baselining**: backfill/recalculation sets `sla_alerted_at` where
appropriate so that a freshly filled deadline does not immediately produce a
storm of breach alerts once alerting exists. It never clears `sla_alerted_at`
except on reopen.

**Stale runs**: a `pending`/`running` run whose row has not changed for more
than 30 minutes is considered abandoned. The next `POST` marks it `failed`
with `error_detail = "abandoned"`, records `sla_policy.recalculation_abandoned`,
and starts the requested run. Within the window the API returns `409
sla_recalc_in_progress`. An abandoned run is terminal: it never runs, writes
or changes again, even if its task is redelivered or invoked manually. Start
a new run instead.

Only one `pending`/`running` run is allowed per organization (partial unique
index). Runs started in one browser session are tracked in that session only;
there is no run-history endpoint.

## 8. API summary

All routes are under `/api/v1`; see [`API.md`](API.md) for request/response
schemas.

| Route | Purpose |
|---|---|
| `GET /organizations/sla-policies` | List policies (add `include_archived=true` to include archived). |
| `POST /organizations/sla-policies` | Create a policy plus its first draft version. |
| `GET /organizations/sla-policies/{id}` | Policy detail with version history. |
| `PATCH /organizations/sla-policies/{id}` | Rename / re-describe. |
| `POST /organizations/sla-policies/{id}/archive` | Archive (future-only). |
| `GET /organizations/sla-policies/{id}/versions` | Version history. |
| `POST /organizations/sla-policies/{id}/versions` | Create a draft, optionally from a published version. |
| `GET /organizations/sla-policies/{id}/versions/{v}` | Version detail (draft reads return `ETag`). |
| `PATCH /organizations/sla-policies/{id}/versions/{v}` | Update draft notes (`If-Match`). |
| `PUT /organizations/sla-policies/{id}/versions/{v}/rules` | **Full replacement** of the draft rule list (`If-Match`). Omitted rules are deleted. |
| `DELETE /organizations/sla-policies/{id}/versions/{v}/rules/{rule}` | Delete one draft rule (`If-Match`). |
| `PUT /organizations/sla-policies/{id}/versions/{v}/rules:reorder` | Reorder by rule id (`If-Match`). Never edit priorities directly. |
| `POST /organizations/sla-policies/{id}/versions/{v}/publish` | Publish a draft (`If-Match`). |
| `POST /organizations/sla-policies/{id}/activate` | Activate a published version (also rollback). |
| `POST /organizations/sla-policies/{id}/deactivate` | Deactivate the policy. |
| `PUT /organizations/sla-default-policy` | Set the organization default. |
| `PUT /assets/{id}/sla-policy` | Assign a policy to an asset. |
| `DELETE /assets/{id}/sla-policy` | Remove an asset assignment. |
| `POST /organizations/sla-recalculations` | Start a run (`202`); `409` while another is active. |
| `GET /organizations/sla-recalculations/{id}` | Run status and counts. |

Draft mutations use optimistic locking: read the version (or mutate it) and
echo the `ETag` back as `If-Match`. A stale token returns `409
sla_version_conflict`; a missing/malformed token returns `428
precondition_required`. The UI keeps the token in component memory only and
never in `localStorage`/`sessionStorage`.

## 9. Operator runbook

### Prerequisites

- PostgreSQL **15 or newer** (the schema uses generated/partial indexes and
  `make_interval` in tests).
- A Celery worker running with the `tasks.sla.*` route. The default route maps
  to the `celery` queue; verify the worker consumes it.
- Redis available for the worker/rate limiter.
- A database role that can run Alembic migrations.

### Rollout order

1. **Migrate**: `alembic upgrade head`. The Phase 4b.5 index migration creates
   plain (non-`CONCURRENTLY`) indexes on `findings`; on a large table this
   takes a write lock for the duration of the build. Schedule it in a
   maintenance window or pre-create the indexes concurrently and mark the
   migration as applied if your policy requires it.
2. **Deploy the API and workers** together. The API is backward compatible
   with old findings (the new fields are additive), but recalculation requires
   the new worker code.
3. **Seed/verify defaults**: organizations created before Slice 4 may have no
   default policy. The backfill script seeds one per organization in its own
   transaction.
4. **Dry-run per organization**:
   ```bash
   DATABASE_URL=... backend/venv/bin/python scripts/backfill_sla.py \
       --org-id 7 --dry-run --batch-size 200
   ```
5. **Real backfill** (omit `--dry-run`), then a recalculation if you changed
   policy resolution for existing findings.
6. **Verify**:
   - `SELECT count(*) FROM findings WHERE due_date IS NULL AND sla_evaluated_at IS NOT NULL;`
     should be zero for assets that resolve to a policy/fallback;
   - sample a finding detail and confirm the `sla` snapshot and `sla_state`;
   - check the run completed with expected counters and no `error_detail`.

### Rollback notes

- Rolling back the application to a pre-4b.5 build is safe at runtime: the new
  tables/columns are additive and old code ignores them. Do **not** downgrade
  the migration on a populated database unless you have exported the SLA
  tables; the downgrade drops them.
- Deactivating a policy is safer than archiving/deleting: it immediately stops
  it resolving for future evaluations while keeping history readable.

### Troubleshooting

| Symptom | Diagnosis / action |
|---|---|
| `POST /sla-recalculations` returns `409 sla_recalc_in_progress` | Another run is active and made progress in the last 30 minutes. Wait for completion. Check `SELECT id, status, updated_at FROM sla_recalculation_runs WHERE organization_id = ... ORDER BY requested_at DESC;` |
| Run stuck in `running`/`pending` | If `updated_at` is older than 30 minutes, post again: the stale run is failed as `abandoned` and replaced. An abandoned run is final and never resumes; work only through the replacement. Also check the Celery worker and `tasks.sla.*` routing. |
| Findings show `no_sla` unexpectedly | The effective policy matched no enabled rule, or all matching rules are disabled. Inspect the pinned snapshot and the active version's rules. |
| Findings show `not_evaluated` | The finding predates the rollout and has no snapshot. Run a backfill. |
| Organization has no default and assets have no assignment | All findings use `fallback_constants`. Set a default policy or assign one; run a recalculation to move existing findings. |
| Asset shows `fallback_constants` after assigning a policy | The assigned policy may be archived, have no active version, or its active version is not published; candidates are skipped. Check the policy detail. |
| Draft save returns `409 sla_version_conflict` | Someone else edited the draft. Reload and reapply. The UI shows a Reload action. |
| Draft save returns `428` | The client did not send `If-Match`. This is a client defect; reload. |
| `422` on rule save | The error envelope's `message` explains the invalid condition (unsupported field/operator/value or duration). |

## 10. Known limitations (current phase)

- **No breach alerts or breach sweep yet.** `sla_alerted_at` is maintained but
  currently unread; the outbox and alerting are deferred to Phase 4b.6.
- **No asset groups.** Assignments are per asset only.
- **Condition fields are limited to `severity` and `category`.** `criticality`,
  `exposure`, `environment`, CVSS and CVE-presence conditions are rejected at
  write time.
- **No run-history endpoint.** The UI tracks only runs started in the current
  browser session; operators use SQL for a historical view.
- **No business calendars.** Durations are fixed multiples of 24 hours.
- **State is presentation-only.** Findings cannot be filtered or exported by
  SLA state in this slice.
