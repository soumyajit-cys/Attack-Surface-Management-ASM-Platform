# Phase 4b.6 — SLA Breach Detection, Outbox and Alerting

**Round 2 technical design document — DESIGN ONLY, NO IMPLEMENTATION**

Labels used throughout: **VERIFIED** = repository fact re-checked during this round with `file:line`; **PROPOSED** = design decision or design text awaiting maintainer approval; **UNRESOLVED** = needs a decision, measurement, or implementation-time verification.

---

## 1. Baseline, verification results and Decision Log

### 1.1 Preconditions checked this round

| Check | Result | Label |
|---|---|---|
| Branch | `main` | VERIFIED (git command this round) |
| HEAD | `e294a57ed58238c59772d0433c14d2bb315664f6` | VERIFIED (git command this round) |
| Ahead/behind `origin/main` | `0` ahead, `1` behind (`git rev-list --left-right --count origin/main...HEAD` → `0 1`) | VERIFIED (git command this round) |
| Working tree | `git status --porcelain` empty | VERIFIED (git command this round) |
| Alembic heads | single head `d0e1f2a3b4c5 (head)` | VERIFIED (alembic command this round) |
| Existing 4b.6 design file | none; `docs/design/` contains only `phase-4b5-sla-policy-design.md` | VERIFIED (ls this round) |

No repository source, test, migration, config, schema or existing doc was modified. No migration, service, test, DB write or commit was run by this round. The only file created is this document. No verification below contradicts any Section 2 decision; two implementation constraints were discovered and are carried into the design: the existing Slack/Discord senders cannot be wrapped externally as single-attempt (they call `_post_with_retry` internally), and the in-app `Alert` representation is possible only as a JSON `message` without a relational finding link (both recorded in D8/D11 and Sections 1.2/5/7).

### 1.2 Read-only verification results

#### 1a. Jira branch of alert dispatch
- **VERIFIED** `send_jira_alert()` (`backend/services/alerts/alerting_service.py:202-257`) builds a Jira issue payload (`project`, `summary`, `description`, `issuetype`, `labels`; `:245-253`) and POSTs it to `f"{base_url}/rest/api/3/issue"` (`:255-257`). It returns the boolean result of `_post_with_retry` (`:255-257`) and does not search for or update an existing issue; no idempotency key/dedupe field is sent and Jira issue creation is a plain POST.
- **VERIFIED** consequently every call creates a new Jira issue and a retry or resend can duplicate a ticket. This is why D9 defers Jira.

#### 1b. Slack/Discord senders, timeouts, 429/Retry-After, egress
- **VERIFIED** `_WEBHOOK_TIMEOUT = 10.0`, `_WEBHOOK_MAX_RETRIES = 2`, `_WEBHOOK_BACKOFF_BASE = 1.5` (`backend/services/alerts/alerting_service.py:32-35`).
- **VERIFIED** `send_slack_alert()` (`:115-172`) ends with `return await _post_with_retry(webhook_url, payload)` (`:172`); `send_discord_alert()` (`:260-288`) ends with `return await _post_with_retry(webhook_url, payload)` (`:288`). Both return `bool`.
- **VERIFIED** `_post_with_retry()` (`:47-102`) first calls `validate_webhook_url(url)` and fails closed without retry on `EgressBlocked` (`:58-62`); then performs `fetch_url_validated(url, method="POST", content=body, auth=auth, headers={"Content-Type": "application/json"}, timeout=_WEBHOOK_TIMEOUT, max_redirects=0)` (`:71-75`). Responses `>= 500` are retried with exponential backoff (`:76-83`); any other `>= 400` (including 429) returns `False` immediately with no `Retry-After` parsing (`:84-86`); `EgressBlocked` returns `False` (`:89-91`); generic exceptions are retried with exponential backoff (`:92-99`). It returns only `bool` and `last_error` is reduced to type/status for logs (no structured status/headers returned).
- **VERIFIED** egress entry points are `fetch_url_validated()` (`backend/utils/egress.py:191-272`) and `validate_webhook_url()` (`:296-321`), returning `FetchResult(status_code, headers, body)` (`:148-154`); validation enforces https/no userinfo/allowlisted port/resolved-IP checks (`:296-321`).
- **VERIFIED (constraint)** a single-attempt adapter cannot simply wrap the public `send_slack_alert`/`send_discord_alert` functions: they internally perform up to 3 HTTP attempts (1 + 2 retries) and return `bool`. A single-attempt, structured-result path requires refactoring/exposing a one-attempt helper (or parameterizing retries) while keeping the existing public functions and their default retry behavior unchanged for legacy callers. This is adopted in Section 5.

#### 1c. In-app `Alert` model
- **VERIFIED** `Alert` (`backend/models/alert.py:18-55`) has columns `id`, non-null `organization_id` (FK `organizations.id` CASCADE, indexed; `:24-29`), nullable `asset_id` (FK `assets.id` CASCADE; `:31-36`), `title`, `severity`, `message` (Text), `read`, `created_at`, `updated_at`. There is no `type`, `finding_id` or `event_id` column and no relational link to findings.
- **VERIFIED** a typed JSON string in `Alert.message` has precedent: `_record_delivery()` stores `json.dumps({"type": "integration_delivery_failed", "integration_id": ..., "channel": ...})` in `message` (`backend/services/alerts/alerting_service.py:407-418`).
- **VERIFIED** `GET /api/v1/alerts` (`backend/app/api/v1/alerts.py:35-79`) exposes only `id, asset_id, asset_name, title, severity, message, read, created_at` and filters by severity/asset_id; a breach alert can therefore be stored without schema change by embedding JSON in `message`, but it has no relational finding link and no dedicated finding filter. D11 adopts the no-schema-change JSON representation (Section 5.4), with the limitation recorded as UNRESOLVED for maintainer sign-off.

#### 1d. Retention patterns and all finding deletion paths
- **VERIFIED** retention rules live in `_AGE_RULES` (`backend/tasks/retention_tasks.py:48-54`) for `scan_module_runs`, `alerts`, `scan_history`, `audit_logs`; `_purge_age_table()` selects ids older than cutoff with a limit, optionally dry-run, then executes `DELETE ... WHERE id IN (...)` (`:57-78`). `purge_expired_records()` runs one pass, commits unless dry-run, expires the session and logs counts (`:117-166`); task wrapper `purge_expired_rows` is at `:169+`. Surplus snapshots use a window-function pattern (`:81-114`). Retention windows/batch size are Settings fields `retention_alert_days=90`, `retention_scan_history_days=180`, `retention_audit_log_days=365`, `retention_snapshot_keep_newest=50`, `retention_batch_limit=1000` (`backend/app/core/config.py:219-228`).
- **VERIFIED** the retention test guard (`backend/tests/v3/test_retention.py:340-359`) requires inbound FKs to purge-target tables to be `ON DELETE SET NULL` or `CASCADE`; targets are currently `{"alerts", "audit_logs", "scan_history", "asset_snapshots", "scan_module_runs"}` (`:345`).
- **VERIFIED** there is no HTTP `DELETE` route for findings or assets: `backend/app/api/v1/findings.py` has no `@router.delete`; `backend/app/api/v1/assets.py` routes are GET/POST only (`:165, 213, 270, 306`); `backend/app/api/v1/organizations.py` has no organization DELETE route (only API-key DELETE at `:382`). Findings are deleted by DB cascade: `findings.organization_id → organizations.id ON DELETE CASCADE` and `findings.asset_id → assets.id ON DELETE CASCADE` (`backend/models/finding.py:74-86`), proved by `test_org_deletion_cascades_with_linked_findings` (`backend/tests/v3/test_sla_policy_migration.py:687-713`, `DELETE FROM organizations` at `:699`, findings count assertion at `:706-707`).
- **VERIFIED** the only raw `DELETE FROM findings` in app/migration code is the historical dedupe cleanup in migration `backend/migrations/versions/20261115_0001-e7f8a9b0c1d2_phase4a_schema.py:144-155`; tests contain `db.delete(finding)` (`backend/tests/test_change_detection.py:282`) only as test setup.
- **VERIFIED** implication for D15: retention must select expired events and let `ON DELETE CASCADE` remove child deliveries (which satisfies the inbound-FK guard), or delete deliveries explicitly before events; pending/delivering events must be excluded by checking delivery state in the same transaction.

#### 1e. Celery version and beat `expires`
- **VERIFIED** `pyproject.toml:24` lists unpinned `"celery"`; `backend/uv.lock:212-213` pins `celery 5.6.3` and `:830-831` pins `kombu 5.6.2`. Installed environment check in this round reported celery 5.6.3 / kombu 5.6.2.
- **VERIFIED** beat and routing are declared in `backend/workers/celery_app.py`: `include` list (`:22-29`, includes `tasks.sla_tasks` at `:28`), queues (`:63-67`, `celery` default at `:68`), `task_routes` (`:69-78`, `tasks.sla.*` → queue `celery` at `:77`, `tasks.retention.*` → `celery` at `:76`), `beat_schedule` dict entries with `task`, numeric `schedule`, and `options` (`:81-102`; existing options use `{"queue": ...}`, e.g. `:85, 90, 95, 100`). Debug eager mode is enabled when `settings.debug` (`:110-112`).
- **VERIFIED (dependency inspection)** Celery 5.6.3 `apply_async` accepts `expires` and writes `options["expiration"]` (`backend/.venv/lib/python3.13/site-packages/celery/app/base.py:844, 908-932`); worker/consumer drops expired messages when `expiration` is set. Therefore a beat entry `options` of `{"queue": "celery", "expires": 60}` is supported and supplies D5's stale-tick drop when cadence is 60s. The value is in seconds (or a datetime/ISO string); expiry applies to broker delivery, not to a task already executing.

#### 1f. Two-session concurrency test pattern
- **VERIFIED** `_second_session(db)` returns `sessionmaker(bind=db.get_bind(), expire_on_commit=False)()` (`backend/tests/v3/test_sla_recalc.py:652-653`), used to hold a competing lock while `execute_run` runs (`:670-680`, `:709-743`). Another pattern creates two `SessionLocal()` instances for single-flight claim verification (`backend/tests/v3/test_dispatch_idempotency.py:234-244`). The `db` fixture uses `NullPool` (`backend/tests/conftest.py:85-86`). New concurrency tests will use `_second_session`/separate sessions with `expire_all()` checks.

#### 1g. Slice 0 touched lines (`sla_recalc.py`, `tasks/sla_tasks.py`)
- **VERIFIED** `_process_batch()` (`backend/services/findings/sla_recalc.py:522-586`) sets `SET LOCAL lock_timeout` (`:532`), locks the run row `FOR UPDATE` (`:534-539`), rolls back/returns `True` if missing or completed (`:540-542`), rolls back/returns `True` if status not in `("pending","running","failed")` (`:543-545`), sets `run.status = "running"` and **clears `run.error_detail = None`** (`:547-548`), then selects findings `FOR UPDATE` (`:550-558`) and processes them.
- **VERIFIED** `execute_run()` (`:592` onward) returns immediately for `completed` (`:599-600`), re-locks the run row `FOR UPDATE` (`:604-609`), returns for `completed` after rollback (`:615-617`), sets `started_at` if null (`:619-620`), then sets `run.status = "running"` and **clears `run.error_detail = None`** (`:622-623`) before batching. Neither function currently refuses an abandoned marker; a worker that already passed `:622-623` would also clear it again at `:548` in the next `_process_batch`.
- **VERIFIED** `tasks/sla_tasks.py:7-8` docstring states redelivery resumes `pending`/`running`/`failed`, and `recalculate_sla_deadlines()` (`:22-31`) calls `execute_run(db, uuid.UUID(str(run_id)))`; no guard exists at task level.
- **VERIFIED** the existing guard test to replace is `test_sla_alerted_at_writes_are_confined` (`backend/tests/v3/test_sla_finding_integration.py:1216-1240`) with regex `\b(?:finding|f)\.sla_alerted_at\s*=\s*[^=]` (`:1211-1213`), roots `("app", "services", "tasks")` (`:1225`), allowlist `{"services/findings/sla_recalc.py"}` (`:1206-1209`). It misses `scripts/`, dict/setattr/raw-SQL forms.

#### 1h. Literal `sla_alerted_at` occurrences in non-test source/scripts/migrations
**VERIFIED** complete list from grep this round (`backend/` excluding `.venv`, `__pycache__`, `tests`, plus repo-root `scripts/`):
- Migrations:
  - `backend/migrations/versions/20261115_0001-e7f8a9b0c1d2_phase4a_schema.py:44` (add column), `:196` (comment), `:197` (`UPDATE findings SET sla_alerted_at = now() WHERE sla_alerted_at IS NULL`), `:231` (drop column).
  - `backend/migrations/versions/20261206_0001-b7c8d9e0f1a2_phase4b5_sla_policy_schema.py:530` (partial index predicate `AND sla_alerted_at IS NULL`).
- Models: `backend/models/finding.py:48` (index predicate), `:156` (column definition).
- Services: `backend/services/findings/sla_recalc.py:161` (docstring), `:170` (read), `:488` (`= None`), `:490` (`= now`); `backend/services/findings/sla.py:173` (docstring), `:522` (`patch["sla_alerted_at"] = None`).
- None in `backend/app/`, `backend/tasks/`, `backend/scripts/`, repo-root `scripts/`, or frontend source. (Docs mention the column but are not source.) This list is the baseline for the D17(ii) allowlist; `models/finding.py` lies outside D17's specified scan roots and is noted in Section 10.

### 1.3 Decision Log (D1–D18; all PROPOSED pending maintainer approval)

| ID | Decision adopted | Alternatives considered and rejected (reason) | Status |
|---|---|---|---|
| D1 | Parent `sla_breach_events` + child `sla_breach_deliveries` (one row per event × integration); event recorded even with zero matching integrations. | Single flat table (duplicates event snapshot and makes per-integration state/unique ledger awkward); send-only audit log (loses durable outbox/retry); in-app Alert only (no delivery state, no retry ledger). | PROPOSED |
| D2 | Event identity `UNIQUE(organization_id, finding_id, due_at)` using exact claimed `due_date`; snapshot `policy_version_id`, `rule_key`, `severity`, viewer-safe finding summary; no hash key. Delivery unique `(event_id, integration_id)`. | Hash key column (opaque, extra index, no benefit over exact triple; timestamp precision ambiguity avoided because DB `timestamptz` equality is exact); `UNIQUE(finding_id)` (prevents a second breach after reopen/new deadline); no unique (duplicate events under retry/race). | PROPOSED |
| D3 | Add `UNIQUE(organization_id, id)` on `findings` and `alert_integrations` via `CREATE UNIQUE INDEX CONCURRENTLY` + `ADD CONSTRAINT ... USING INDEX` in autocommit; composite tenant FKs only; all FKs `NO ACTION` or `CASCADE` (never `SET NULL`): events→findings CASCADE, deliveries→events CASCADE, deliveries→integrations CASCADE; tolerate/log 0-row completion UPDATE. | Single-column FKs to tenant rows (cross-tenant reference possible if id forged, weaker tenant integrity); `SET NULL` (would orphan/misattribute alert history and breaks retention guard expectations); blocking unique index build (long lock on findings/integrations). | PROPOSED |
| D4 | `sla_alerted_at` set to sweep's `now` in the same tx that inserts event + deliveries; baseline semantics unchanged; reopen clears; escalation preserves; sweep module only new writer. | Separate claim tx then marker (crash window duplicates or missed event); separate `event_exists` flag (scheme change and two sources of truth); letting sweep tie marker to event creation asynchronously (duplicate risk). | PROPOSED |
| D5 | Beat every 60s on queue `celery`, `expires` = cadence (60s); per-org batches 200 with per-tick cap; rotating org order; `SELECT ... FOR UPDATE SKIP LOCKED`; `SET LOCAL lock_timeout`; scope `open`/`in_progress` only (`accepted_risk` excluded per 4b.5 D8); one app-clock UTC `now` per batch; strict `due_date < :now`; parity test vs `is_breached()`; no DB tx during HTTP. | `<=` boundary (contradicts `is_breached()` `now > due_date`); including `accepted_risk` (4b.5 D8 excludes it); unscoped scan (locks whole table, starves small orgs); one tx for all orgs/HTTP (long locks); no expires (stale ticks pile up). | PROPOSED |
| D6 | Kill switches in Settings/code: `SLA_BREACH_SWEEP_ENABLED` and `SLA_BREACH_DELIVERY_ENABLED`, both default `False`; delivery off leaves events pending. | Default-on (would notify existing breaches on deploy); one combined flag (cannot inspect pending events before send); hard-coded env-only (harder test control) — using Settings bool supports both env override and tests. | PROPOSED |
| D7 | Delivery states `pending → delivering → delivered`, retry back to `pending` with `next_attempt_at`, `failed` (permanent/exhausted), `suppressed`; columns `attempts`, `max_attempts=5`, `next_attempt_at`, `lease_token`, `lease_expires_at` (5 min), `claimed_by`, sanitized `last_error`, `last_http_status`, `delivered_at`, `suppressed_reason`; claim via `SKIP LOCKED`; completion conditional on `lease_token`; reaper reclaims expired leases (counts attempt) or fails when exhausted; lease > worst-case HTTP. | Hold transaction/locks during HTTP (blocks and risks idle-in-transaction; violates D5); timeout-based claim without lease token (late completion can overwrite reaped state); unbounded attempts/no lease reaper (poisoned rows stuck `delivering` forever); fewer states (cannot distinguish retry scheduling, permanent failure, suppression). | PROPOSED |
| D8 | Outbox owns retry/backoff (60s base, doubling, jitter, 1h cap); channel senders wrapped by single-attempt adapter returning structured result. Retryable: network errors, 5xx, 408, 429 (bounded `Retry-After`); permanent: other 4xx, blocked egress, unreadable secret. | Keeping sender-internal retries (multiplies outbox attempts, hides status/Retry-After; verified 1b constraint); retrying all 4xx (invalid webhook/token never heals; wastes attempts and floods); treating 429 as permanent (loses rate-limit recovery); infinite retry (poison message/queue stall). | PROPOSED |
| D9 | Channels v1: Slack and Discord only; Jira and EMAIL deferred. | Jira v1 (each call creates a new issue with no dedupe/idempotency; verified 1a; would duplicate tickets on retry/outbox); EMAIL v1 (no breach-email adapter/consent design in scope; defer). | PROPOSED |
| D10 | Snapshot active integrations matching `min_severity` at event creation; never add later integrations to historical events. Delivery re-check: integration exists/active/readable, finding exists/actionable, `finding.due_date == event.due_at`; else suppress with `integration_unavailable`, `finding_not_actionable`, or `superseded`. | Re-query matching integrations at send time (historical events would fan out to newly added integrations and mis-summarize old events; recipient set drifts per retry); no re-check (sends alerts for resolved/reopened/changed deadlines or disabled channels); deleting delivery instead of suppressing (loses audit ledger). | PROPOSED |
| D11 | Flood control: per integration per tick, send up to 5 individual messages; beyond that send ONE grouped message (count + top 10 by severity); all grouped deliveries marked together and group failure retries all; per-event ledger never dropped/merged. In-app Alert per event only if no schema change (1c allows JSON `message` form). | One message per event unbounded (webhook flood after backfill/sweep); collapsing grouped rows into one delivery/deleting per-event rows (violates per-event ledger/audit and breaks identity/suppression); silent summary only (loses individual event state); in-app Alert with schema change (deferred per D11 constraint). | PROPOSED |
| D12 | No alerts for `accepted_risk`, NULL `due_date`, or dismissed findings. | Include `accepted_risk` (contradicts 4b.5 D8 scope); alert NULL due (no deadline exists); alert dismissed (noise; legacy `process_finding_alerts` also skips dismissed at `alerting_service.py:369-373`). | PROPOSED |
| D13 | Read-only API endpoints under `ALERT_MANAGE`: event list (filters `status`, `severity`, `since`), event detail with deliveries, counts summary; no retry/cancel/replay; UI section on existing Alerting page; never expose webhook URLs/secrets; register RBAC and tenant matrices; regenerate OpenAPI. | Mutating retry/cancel/replay endpoints (adds operator risk/abuse surface before outbox proven); public/finding:read access (exposes delivery/integration operational data; ALERT_MANAGE matches existing `/alerting` admin routes); new separate page (D13 specifies existing Alerting page); exposing raw `last_error` un-sanitized or config (secret leak). | PROPOSED |
| D14 | Low-cardinality metrics (sweep runs/duration, events created, deliveries by channel/outcome, pending count, oldest-pending age, lease reaps, suppressions) and structured logs with opaque IDs; `/health` stays static; admin failure detection specified without a new table (metrics/logs + summary API/UI; existing integration `last_error` reuse). See Section 8 for the mechanism and caveats. | High-cardinality org/finding labels (Prometheus cardinality explosion); changing `/health` to DB-check (violates static health requirement and probes coupling); new heartbeat table (avoided for v1; UNRESOLVED fallback if metrics-only is insufficient); logging URLs/secrets (leak). | PROPOSED |
| D15 | Retention: delivered/suppressed events purged after 90 days, failed after 180, constants via retention-task pattern; pending/delivering never purged. | Purging pending/delivering (loses undelivered alerts); same 90d for failed (drops longer-lived failure audit); env-only configurable (D18 says code constants initially; retention task pattern can host constants in code and reuse structure); deleting children first without transaction (breaks consistency). | PROPOSED |
| D16 | Ship both flags off; runbook: deploy migrations/code → `scripts/backfill_sla.py` all orgs → read-only check for unflagged overdue findings in sweep scope → baseline step sets `sla_alerted_at = now` for those (script option/tiny script, no schema change) → enable sweep with delivery off → inspect events → enable delivery; rollback by flags. | Enabling sweep immediately after deploy (first-sweep flood of all historical overdue findings); enabling delivery with sweep (no inspection point); schema/data change for baseline (unneeded; marker column exists); skipping backfill (due dates missing/wrong). | PROPOSED |
| D17 | Slice 0 (no migration, first slice): (i) stale-run hardening — lock run row `FOR UPDATE` at start of every batch and refuse without writing when `status='failed' AND error_detail='abandoned'`; never clear marker on resume; redelivered abandoned task no-op; tests: abandoned cannot resume while replacement pending/running/completed, live worker stops at next batch after abandonment, ordinary lock-timeout failed run resumes; guard both `execute_run` pre-mutation and `_process_batch` (since a live worker passed execute_run then clears at `_process_batch:548`). (ii) Replace regex guard with literal `sla_alerted_at` scan under `app/, services/, tasks/, scripts/` against explicit allowlist covering dict/setattr/raw-SQL; migrations scanned separately against explicit allowlist; negative test proves scan catches each form. | Relying on task redelivery/old regex (verified 1g: `execute_run:622-623` and `_process_batch:548` clear `error_detail`; a live worker's next batch would overwrite `abandoned`; old regex misses scripts and dict/setattr/SQL forms — verified 1h); only execute_run guard (live worker race); only `_process_batch` guard (execute_run mutates `running`/clears marker first); schema change to add lock/tombstone column (not needed for Slice 0). | PROPOSED |
| D18 | Constants in code initially (not env): cadence 60s, per-org batch 200, per-tick cap (value proposed below), lease 5 min, max attempts 5, backoff per D8. | Env-configurable every knob (config drift, requires restart and untested combinations; deployment tuning premature); no caps (unbounded tick). | PROPOSED |

**PROPOSED constants** (Section 2/5; per-tick cap value is called out for sign-off): `SWEEP_CADENCE_SECONDS = 60`, `SWEEP_BATCH_SIZE = 200`, `SWEEP_PER_TICK_FINDING_CAP = 2000`, `DELIVERY_CADENCE_SECONDS = 60`, `DELIVERY_PER_TICK_CAP = 5000` (deliveries), `MAX_INDIVIDUAL_PER_INTEGRATION_TICK = 5`, `LEASE_SECONDS = 300`, `MAX_ATTEMPTS = 5`, `LOCK_TIMEOUT_MS = 2000`, `BACKOFF_BASE_SECONDS = 60`, `BACKOFF_CAP_SECONDS = 3600`, `GROUP_TOP_N = 10`. `SWEEP_PER_TICK_FINDING_CAP` and `DELIVERY_PER_TICK_CAP` values are **UNRESOLVED** for maintainer sign-off.

---

## 2. Sweep algorithm (PROPOSED design; EXPLAIN items UNRESOLVED)

### 2.1 Schedule, flags and constants
- **PROPOSED** add a beat entry in `backend/workers/celery_app.py` (structure verified `:81-102`) named `"sweep-sla-breach-events"`:
  ```python
  "sweep-sla-breach-events": {
      "task": "tasks.sla.sweep_sla_breach_events",
      "schedule": SWEEP_CADENCE_SECONDS,          # 60.0
      "options": {"queue": "celery", "expires": 60},
  },
  ```
  Task name is matched by existing `"tasks.sla.*": {"queue": "celery"}` route (`workers/celery_app.py:77`). The implementation may live in `backend/tasks/sla_breach_tasks.py` (added to `include`) or in `tasks/sla_tasks.py`; this document assumes a new module `tasks.sla_breach_tasks` for separation and names it in the allowlist matrix in Section 10. **VERIFIED** `tasks.sla_tasks` is already included (`celery_app.py:28`) and `tasks.sla.*` routes to queue `celery` (`:77`); `expires` support is verified in 1e.
- **PROPOSED** the task loads `settings` and returns immediately with a structured log/metric when `settings.sla_breach_sweep_enabled` is false. Both flags are new `Settings` fields in `backend/app/core/config.py` (BaseSettings pattern verified at `:41-45`), default `False`:
  - `sla_breach_sweep_enabled: bool = False` ↔ env `SLA_BREACH_SWEEP_ENABLED`
  - `sla_breach_delivery_enabled: bool = False` ↔ env `SLA_BREACH_DELIVERY_ENABLED`
  **VERIFIED** neither name exists today (grep found no `SLA_BREACH`/`sla_breach` in backend). **PROPOSED** flip requires worker restart because Settings is loaded at import; documented in runbook.
- **PROPOSED** code constants (D18, not env): `SWEEP_BATCH_SIZE = 200`, `SWEEP_PER_TICK_FINDING_CAP = 2000`, `SWEEP_LOCK_TIMEOUT_MS = 2000`, `SWEEP_CADENCE_SECONDS = 60`.
- **PROPOSED** per-tick cap semantics: a tick processes findings in batches of at most 200, counting findings claimed (processed) toward `SWEEP_PER_TICK_FINDING_CAP`; the task stops when the cap is reached, even if more eligible findings/orgs remain. Each batch is one short transaction; `FOR UPDATE SKIP LOCKED` ensures concurrent ticks do not duplicate claims and simply move on. Per-tick cap values are **UNRESOLVED** for sign-off.

### 2.2 Scope and strict boundary
**PROPOSED** eligible findings predicate (matches the existing partial index and D5/D12):
- `organization_id = :organization_id`
- `status IN ('open', 'in_progress')` (excludes `resolved`, `false_positive`, `accepted_risk`; verified actionable statuses in `backend/scripts/export_openapi.py:56-65`)
- `due_date IS NOT NULL`
- `due_date < :now` (strict `<`, never `<=`)
- `sla_alerted_at IS NULL`

**VERIFIED** parity source of truth is `is_breached(now, due_date)` returning `False` for `None` and `now > due_date` (`backend/services/findings/sla.py:383-387`); strict `<` with a single `now` is the set-complement of `now > due_date` (equal instant is not breached and not swept). **PROPOSED** a parametrized parity test iterates `due_date = now - 1µs`, `now`, `now + 1µs`, `None` and asserts SQL predicate and `is_breached()` agree for each, plus an integration test where a finding exactly at `:now` is not swept until the next tick with a later `now`.

**VERIFIED** existing partial index `ix_sla_findings_sweep` on `findings (organization_id, due_date)` with predicate `due_date IS NOT NULL AND sla_alerted_at IS NULL AND status IN ('open','in_progress')` (`backend/models/finding.py:42-51`; migration `backend/migrations/versions/20261206_0001-b7c8d9e0f1a2_phase4b5_sla_policy_schema.py:524-533`). The sweep `WHERE` clause matches the predicate and has equality on `organization_id` plus range on `due_date`, so the index can supply both selectivity and `(organization_id, due_date)` order; `FOR UPDATE SKIP LOCKED` still needs heap row fetches. Whether the planner chooses this index and whether `ORDER BY due_date, id` adds a sort are **UNRESOLVED** until EXPLAIN (checklist 2.7).

### 2.3 Exact proposed SQL and transaction shape
**PROPOSED** task flow:

```text
def sweep_sla_breach_events():
    if not settings.sla_breach_sweep_enabled: log/metric disabled; return
    tick_started = monotonic()
    processed = 0
    try:
        while processed < SWEEP_PER_TICK_FINDING_CAP:
            org_ids = SELECT id FROM organizations ORDER BY id   # short read tx or same connection
            if not org_ids: break
            start = int(now_epoch // SWEEP_CADENCE_SECONDS) % len(org_ids)
            rotated = org_ids[start:] + org_ids[:start]
            progressed = False
            for org_id in rotated:
                if processed >= SWEEP_PER_TICK_FINDING_CAP: break
                while processed < SWEEP_PER_TICK_FINDING_CAP:
                    now = datetime.now(timezone.utc)       # one app-clock UTC now per batch
                    claimed = sweep_one_batch(org_id, now, remaining_cap)
                    if claimed == 0: break
                    processed += claimed
                    progressed = True
            if not progressed: break
        record sweep_run(completed), duration; log summary
    except Exception:
        record sweep_run(error); log exception; re-raise (Celery failure metric/DLQ path)
```

**PROPOSED** org rotation without a new table: read organization ids sorted by `id`, compute `start = (now // 60) % len(org_ids)` and rotate; each tick starts one org later than the previous minute, so a large backlog in one org cannot permanently consume the per-tick cap. If org count changes, the rotation still visits all orgs over ticks; a tick that finds no eligible rows in any org exits. The `now_epoch` used for rotation is wall-clock minutes (not the per-batch `now`, though they coincide). This is stateless and survives worker restarts. Label PROPOSED.

**PROPOSED** `sweep_one_batch(org_id, now, remaining)` runs one transaction:

```sql
SET LOCAL lock_timeout = '2000ms';

SELECT f.id, f.organization_id, f.asset_id, f.title, f.category,
       f.description, f.recommendation, f.severity, f.status,
       f.due_date, f.sla_policy_id, f.sla_policy_version_id,
       f.sla_rule_id, f.sla_rule_key, f.first_seen_at, f.created_at
FROM findings AS f
WHERE f.organization_id = :organization_id
  AND f.status IN ('open', 'in_progress')
  AND f.due_date IS NOT NULL
  AND f.due_date < :now
  AND f.sla_alerted_at IS NULL
ORDER BY f.due_date, f.id
LIMIT :batch_size          -- min(200, remaining_cap)
FOR UPDATE OF f SKIP LOCKED;
```

Then, in the same transaction, for each locked row (Python-loop, deterministic order returned):
1. Compute snapshot: `due_at = finding.due_date` (exact value read), `policy_version_id = finding.sla_policy_version_id` (nullable snapshot, no FK), `rule_key = finding.sla_rule_key` (UUID nullable), `severity = finding.severity`, `finding_summary = {"title": finding.title, "category": finding.category, "asset_id": finding.asset_id, "due_at": iso(finding.due_date), "severity": finding.severity}` (viewer-safe allowlisted keys; no descriptions/recommendations that could carry sensitive details unless product decides otherwise — **UNRESOLVED** minimal summary keys for sign-off).
2. Insert event with `ON CONFLICT (organization_id, finding_id, due_at) DO NOTHING RETURNING id` (unique constraint D2). If no id returned, the event already exists (for example marker was cleared while due_at did not change): log `event_dedupe`, skip delivery creation, still stamp `sla_alerted_at = :now` for this finding so the marker matches the existing ledger.
3. If a new event id is returned: select active integrations for `organization_id` with channel in (`slack`, `discord`), call existing `severity_meets_threshold(finding.severity, integration.min_severity)` in Python (**VERIFIED** helper at `backend/services/alerts/alerting_service.py:38-44`, raises-free and returns false on unknown severity), and bulk-insert one `sla_breach_deliveries` row per matching integration: `status='pending'`, `attempts=0`, `max_attempts=5`, `next_attempt_at=now`, `channel=integration.channel.value`. Zero matches inserts zero delivery rows; the event is still committed (D1).
4. If in-app Alert is adopted (D11/Section 5.4): insert one `alerts` row in the same tx with `organization_id`, `asset_id=finding.asset_id`, `title`, `severity=finding.severity`, `message=json.dumps({"type":"sla_breach","event_id":..., "finding_id":..., "due_at":...})`; no schema change.
5. Stamp marker in the same tx: `UPDATE findings SET sla_alerted_at = :now WHERE organization_id = :organization_id AND id = ANY(:ids) AND sla_alerted_at IS NULL AND status IN ('open','in_progress') AND due_date < :now`. Rows are already `FOR UPDATE`-locked, so the rowcount equals the claimed set; assert/log rowcount mismatch. Because marker, event and deliveries commit together (D4), a crash rolls back all, and a retry claims the same findings and inserts the same events.
6. `COMMIT`; return number of claimed findings.

**PROPOSED** error handling: if `lock_timeout` fires on a batch, roll back the batch, log a structured warning (`sweep_batch_lock_timeout`, org_id), and continue with the next org/batch (do not abort the whole tick unless repeated failures; tick outcome metric records partial/error if uncaught). Do not sleep/retry inside the transaction. No HTTP is performed anywhere in the sweep transaction or task.

### 2.4 Budget, both caps and back-pressure
- **PROPOSED** outer loop continues batches/orgs while `processed < SWEEP_PER_TICK_FINDING_CAP`; one batch = at most 200 findings; `LIMIT` is `min(200, remaining)`. If an org has 1,000 eligible findings, the tick creates at most `cap` events across batches/orgs; the next tick continues (marker makes already-processed rows ineligible). The cap prevents a single tick from running unbounded; because rows are marked in the same tx, work is naturally resumable across ticks.
- **PROPOSED** if no progress (`progressed == False`) stop early; otherwise after the cap, stop and leave the rest for the next tick. A large backlog drains at up to 2,000 findings/min (PROPOSED value; UNRESOLVED sign-off) while respecting one short tx per ≤200 rows.
- **PROPOSED** if a batch yields fewer than `batch_size` rows (and cap not hit), that org is drained for this tick and the loop moves to the next org; if the batch was full and cap remains, loop the same org again. Org rotation plus cap prevents one large org from starving others on later ticks.

### 2.5 Parity and event snapshot details
- **PROPOSED** severity ordering/recipient matching uses the existing `severity_meets_threshold` (`backend/services/alerts/alerting_service.py:38-44`, `SEVERITY_ORDER` `:24-30`) rather than SQL enum comparison; findings.severity is `String` (VERIFIED `models/finding.py:90`) while `alert_integrations.min_severity` is a Postgres enum (`models/alert_integration.py:77-81`), so Python comparison avoids enum cast/collation pitfalls and matches legacy alerting semantics. Unknown finding severity currently matches nothing (`severity_meets_threshold` returns False) (**VERIFIED** `:38-44`); design keeps that.
- **PROPOSED** snapshot `severity` is the literal finding severity at event creation (not normalized), so event list filters and display reflect what was seen; `finding_summary` keys are fixed and never include secrets/webhook URLs.
- **PROPOSED** snapshot recipient set is fixed at event creation (D10); later integration creation/activation does not create deliveries for existing events, and integration deletion cascades its delivery rows (D3). `policy_version_id`/`rule_key` are point-in-time snapshots with no FK so policy archive/version immutability does not couple alert retention.

### 2.6 Index and lock behavior (PROPOSED analysis)
- **PROPOSED** the sweep query's index condition is `organization_id = :org AND due_date < :now` with partial predicate matching `ix_sla_findings_sweep`; the remaining filters (`status`, `sla_alerted_at IS NULL`) are implied by the partial predicate, and `FOR UPDATE SKIP LOCKED` visits candidate heap rows. `ORDER BY due_date, id` may use the index's `due_date` ordering and sort ties by id; if the planner still sorts the ≤200 rows this is acceptable, to be confirmed by EXPLAIN.
- **PROPOSED** `SET LOCAL lock_timeout = '2000ms'` is a transaction-local guard against waiting behind `PATCH`/bulk/rescan/cascade locks; `SKIP LOCKED` already skips row locks held by another sweep, but cascade/DDL/table locks are bounded by lock_timeout. `statement_timeout` is optional; if added use e.g. `15s` (UNRESOLVED value) to bound worst-case batch writes.

### 2.7 EXPLAIN checklist to run on a scratch DB during implementation (UNRESOLVED here)
All EXPLAIN items are **UNRESOLVED** until run on a representative scratch DB (never on production; this round ran none):
1. `EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT)` of the sweep SELECT (without `FOR UPDATE` and with it, on a seeded table with multiple orgs and an old/new due_date mix): confirm it uses `ix_sla_findings_sweep` (Index Scan/Bitmap) and does not Seq Scan findings for a selective org/deadline; note whether a Sort appears for `due_date, id` and its cost with LIMIT 200.
2. Verify strict boundary: with `due_date = :now` exactly, row is not returned; with `due_date = :now - 1 microsecond`, row is returned (parity with `is_breached()` `sla.py:383-387`).
3. Check `SELECT ... FOR UPDATE OF f SKIP LOCKED` plan and lock behavior when a second session holds a row lock (skips locked row, still returns other eligible rows).
4. `EXPLAIN (ANALYZE, BUFFERS)` of delivery claim query and reaper query (Section 3.5/5.2): confirm partial indexes `ix_sla_breach_deliveries_claim` / `ix_sla_breach_deliveries_reaper` are used.
5. `EXPLAIN` of API event list query (org + since + derived status EXISTS) and summary aggregation; confirm `ix_sla_breach_events_org_created` and deliveries `(organization_id,event_id)`/`(event_id,status)` usage and acceptable cost.
6. `EXPLAIN` of retention candidate query (Section 9) with `NOT EXISTS` on deliveries and age cutoffs; record whether an index on events `(created_at, id)` is used and whether a partial/denormalized status is needed later.
7. Simulate concurrent sweep ticks and confirm SKIP LOCKED yields no duplicate event unique violations and each batch returns within lock_timeout.
8. Check table/index sizes and vacuum/bloat assumptions after CONCURRENTLY unique index builds.

---

## 3. DDL proposal (design text; no migration written this round)

All DDL below is **PROPOSED**. Names are suggestions; implementation must keep existing naming conventions (`uq_*`, `ix_*`, `fk_*`, `ck_*`) and create migrations only in the schema slice (Section 10).

### 3.1 Prerequisite migration A: tenant unique keys with CONCURRENTLY
**VERIFIED** existing findings/integrations PKs are `id` only; there is no `(organization_id, id)` unique constraint (`models/finding.py:29-70, 72`; `models/alert_integration.py:38-49`). **VERIFIED** precedent for `autocommit_block()` and `CREATE ... CONCURRENTLY` is migration `20261115_0001-e7f8a9b0c1d2_phase4a_schema.py:163-170`; Alembic online context uses a normal connection/transaction (`backend/migrations/env.py:36-50`).

**PROPOSED** migration A (`upgrade`):
```sql
-- inside op.get_context().autocommit_block() (autocommit connection):
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS uq_findings_org_id_id
    ON findings (organization_id, id);
ALTER TABLE findings
    ADD CONSTRAINT uq_findings_org_id_id UNIQUE USING INDEX uq_findings_org_id_id;

CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS uq_alert_integrations_org_id_id
    ON alert_integrations (organization_id, id);
ALTER TABLE alert_integrations
    ADD CONSTRAINT uq_alert_integrations_org_id_id UNIQUE USING INDEX uq_alert_integrations_org_id_id;
```
Notes (PROPOSED): because `id` is already the primary key, `(organization_id, id)` cannot contain duplicate pairs, so the CONCURRENTLY unique build cannot fail on existing data (uniqueness guaranteed); it avoids a long blocking build on findings/integrations. `CREATE UNIQUE INDEX CONCURRENTLY` must not run inside a transaction block; `autocommit_block()` provides that (precedent `20261115...:167`). If a concurrent build fails, PostgreSQL leaves an INVALID index; the migration/runbook should detect `pg_index.indisvalid = false`, `DROP INDEX CONCURRENTLY IF EXISTS` it, and retry; adding the constraint with `USING INDEX` takes a brief table lock for catalog update. It is recommended to run migration A and B as separate revisions so the brief locks and the CONCURRENTLY block are isolated and A can be retried independently.

**PROPOSED** downgrade A (after migration B's tables are dropped): drop constraints (`ALTER TABLE findings DROP CONSTRAINT IF EXISTS uq_findings_org_id_id; ALTER TABLE alert_integrations DROP CONSTRAINT IF EXISTS uq_alert_integrations_org_id_id;`); dropping the constraint drops its owned index. If the constraint was never added after an INVALID build, `DROP INDEX CONCURRENTLY IF EXISTS uq_findings_org_id_id;` in an autocommit block.

### 3.2 New table: `sla_breach_events` (PROPOSED)
```sql
CREATE TABLE sla_breach_events (
    id                 BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    organization_id    INTEGER NOT NULL
                       REFERENCES organizations(id) ON DELETE CASCADE,
    finding_id         INTEGER NOT NULL,
    due_at             TIMESTAMPTZ NOT NULL,
    policy_version_id  INTEGER NULL,          -- point-in-time snapshot, no FK
    rule_key           UUID NULL,             -- snapshot of findings.sla_rule_key
    severity           VARCHAR(32) NOT NULL,  -- snapshot of findings.severity
    finding_summary    JSONB NOT NULL DEFAULT '{}'::jsonb, -- viewer-safe allowlisted keys
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_sla_breach_events_org_finding_due
        UNIQUE (organization_id, finding_id, due_at),
    CONSTRAINT uq_sla_breach_events_org_id
        UNIQUE (organization_id, id),
    CONSTRAINT fk_sla_breach_events_finding
        FOREIGN KEY (organization_id, finding_id)
        REFERENCES findings (organization_id, id)
        ON DELETE CASCADE
);
```
Notes (PROPOSED): `uq_sla_breach_events_org_finding_due` is D2 event identity. `uq_sla_breach_events_org_id` is the tenant target for deliveries' composite FK. The direct `organization_id → organizations.id CASCADE` keeps org deletion direct; the composite finding FK enforces same-tenant integrity and cascades deletion when a finding is deleted (including via org/asset cascade). All FKs are CASCADE (never SET NULL). Event snapshots have no FK to policy versions/rules to keep historical alerts independent of policy archive/cleanup; `policy_version_id`/`rule_key` are nullable because findings may have NULL linkage.

### 3.3 New table: `sla_breach_deliveries` (PROPOSED)
```sql
CREATE TABLE sla_breach_deliveries (
    id                BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    organization_id   INTEGER NOT NULL
                      REFERENCES organizations(id) ON DELETE CASCADE,
    event_id          BIGINT NOT NULL,
    integration_id    INTEGER NOT NULL,
    channel           VARCHAR(16) NOT NULL,       -- snapshot: slack|discord in v1
    status            VARCHAR(16) NOT NULL DEFAULT 'pending',
    attempts          INTEGER NOT NULL DEFAULT 0,
    max_attempts      INTEGER NOT NULL DEFAULT 5,
    next_attempt_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    lease_token       UUID NULL,
    lease_expires_at  TIMESTAMPTZ NULL,
    claimed_by        VARCHAR(128) NULL,
    last_error        TEXT NULL,                  -- sanitized, no URLs/secrets
    last_http_status  INTEGER NULL,
    delivered_at      TIMESTAMPTZ NULL,
    suppressed_reason VARCHAR(32) NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_sla_breach_deliveries_event_integration
        UNIQUE (event_id, integration_id),
    CONSTRAINT fk_sla_breach_deliveries_event
        FOREIGN KEY (organization_id, event_id)
        REFERENCES sla_breach_events (organization_id, id)
        ON DELETE CASCADE,
    CONSTRAINT fk_sla_breach_deliveries_integration
        FOREIGN KEY (organization_id, integration_id)
        REFERENCES alert_integrations (organization_id, id)
        ON DELETE CASCADE,
    CONSTRAINT ck_sla_breach_deliveries_status
        CHECK (status IN ('pending','delivering','delivered','failed','suppressed')),
    CONSTRAINT ck_sla_breach_deliveries_attempts
        CHECK (attempts >= 0 AND attempts <= max_attempts AND max_attempts > 0),
    CONSTRAINT ck_sla_breach_deliveries_channel
        CHECK (channel IN ('slack','discord')),
    CONSTRAINT ck_sla_breach_deliveries_suppressed_reason
        CHECK (suppressed_reason IS NULL OR suppressed_reason IN
               ('integration_unavailable','finding_not_actionable','superseded')),
    CONSTRAINT ck_sla_breach_deliveries_lease
        CHECK ((status = 'delivering') = (lease_token IS NOT NULL))
);
```
Notes (PROPOSED): this implements every D7 column. `attempts` is incremented exactly once on claim (one lease = one attempt); the reaper "counting attempt" means it inspects the already-incremented `attempts` and fails at `attempts >= max_attempts`, otherwise requeues. The lease check enforces token/status consistency (claim sets both, completion/reap clears both). `channel` is a snapshot of the integration channel for API/metrics without joining; `integration_id` composite FK still guarantees the integration exists in the same org and cascades deletion. `suppressed_reason` check lists D10's three reasons. The `UNIQUE (event_id, integration_id)` implements D2. Completion UPDATEs are conditional on `lease_token` and tolerate 0 rows with a log (D3/D7).

### 3.4 New indexes (PROPOSED)
```sql
-- Event list (org-scoped, newest first) and tenant lookups:
CREATE INDEX ix_sla_breach_events_org_created
    ON sla_breach_events (organization_id, created_at DESC, id DESC);
-- Optional severity filter acceleration; severity is low-cardinality:
CREATE INDEX ix_sla_breach_events_org_severity_created
    ON sla_breach_events (organization_id, severity, created_at DESC);

-- Delivery ledger indexes:
-- event FK/cascade + per-event detail:
CREATE INDEX ix_sla_breach_deliveries_org_event
    ON sla_breach_deliveries (organization_id, event_id);
-- integration FK/cascade + per-integration grouping in claim discovery:
CREATE INDEX ix_sla_breach_deliveries_org_integration
    ON sla_breach_deliveries (organization_id, integration_id);
-- claim: due pending rows ordered oldest-first:
CREATE INDEX ix_sla_breach_deliveries_claim
    ON sla_breach_deliveries (next_attempt_at, id)
    WHERE status = 'pending';
-- reaper: expired delivering leases:
CREATE INDEX ix_sla_breach_deliveries_reaper
    ON sla_breach_deliveries (lease_expires_at, id)
    WHERE status = 'delivering';
-- derived event status / detail support:
CREATE INDEX ix_sla_breach_deliveries_event_status
    ON sla_breach_deliveries (event_id, status);
-- retention age scan:
CREATE INDEX ix_sla_breach_events_created_at
    ON sla_breach_events (created_at, id);
```
The existing `uq_sla_breach_events_org_finding_due` also serves finding FK/cascade lookups (leading `organization_id, finding_id`), and `uq_sla_breach_deliveries_event_integration` serves event/integration uniqueness. Index set is **PROPOSED**; prune any unused indexes after EXPLAIN checklist (UNRESOLVED).

### 3.5 Queries these indexes serve (PROPOSED, see Section 5 for full delivery SQL)
- **Sweep:** `SELECT ... FROM findings WHERE organization_id = :org AND status IN ('open','in_progress') AND due_date IS NOT NULL AND due_date < :now AND sla_alerted_at IS NULL ORDER BY due_date, id LIMIT 200 FOR UPDATE OF f SKIP LOCKED;` → existing `ix_sla_findings_sweep`.
- **Event insert:** `INSERT INTO sla_breach_events (...) VALUES (...) ON CONFLICT (organization_id, finding_id, due_at) DO NOTHING RETURNING id;` → `uq_sla_breach_events_org_finding_due`.
- **Delivery insert:** bulk `INSERT INTO sla_breach_deliveries (...) VALUES (...), ... ON CONFLICT (event_id, integration_id) DO NOTHING;` → `uq_sla_breach_deliveries_event_integration`.
- **Claim discovery/claim:** due pending grouped by integration, then per-integration claim with `FOR UPDATE SKIP LOCKED` → `ix_sla_breach_deliveries_claim` (and `ix_sla_breach_deliveries_org_integration` for grouping).
- **Reaper:** `SELECT id FROM sla_breach_deliveries WHERE status='delivering' AND lease_expires_at <= :now ORDER BY lease_expires_at, id LIMIT :batch FOR UPDATE SKIP LOCKED;` → `ix_sla_breach_deliveries_reaper`.
- **Completion:** `UPDATE sla_breach_deliveries SET ... WHERE id = :id AND status='delivering' AND lease_token = :token RETURNING id;` → PK.
- **Event list/detail/summary:** org/created and event/status indexes (derived status semantics in Section 7.3).
- **Retention:** events older than cutoff with delivery-state NOT EXISTS; `ix_sla_breach_events_created_at` + deliveries event/status indexes (query in Section 9).

### 3.6 Migration B ordering and downgrade (PROPOSED)
1. Run prerequisite migration A (unique `(organization_id, id)` on findings and alert_integrations).
2. Run migration B in a normal transaction: create `sla_breach_events`, `sla_breach_deliveries`, indexes, constraints. No data backfill in migrations; rollout baseline is a script (D16).
3. Downgrade B: `DROP TABLE sla_breach_deliveries; DROP TABLE sla_breach_events;` (drops their indexes/constraints). This deletes the alert ledger; document in runbook that downgrade should only be used with alert history intentionally discarded/exported and flags off.
4. Downgrade A: drop the two unique constraints (and their indexes) as in 3.1. If migration B is still present, composite FKs depend on A, so downgrade order is B then A.
5. No existing data/schema columns are altered except adding the two unique constraints; no changes to `findings` columns, `sla_alerted_at`, alerts, or existing alerting tables.

### 3.7 ORM model notes (PROPOSED)
New models `SlaBreachEvent` and `SlaBreachDelivery` (e.g., `backend/models/sla_breach.py`) with relationships (`event.deliveries`) and table args matching constraints/indexes; exported from `models/__init__.py`; imports added to any model discovery/base metadata paths consistent with existing models. `Finding`/`AlertIntegration` models do not need new column changes; their table args may declare the new unique constraints/indexes only if the project's metadata tests require parity between models and migrations (**UNRESOLVED** until checking existing metadata parity tests in the schema slice).

---

## 4. Event creation transaction and the `sla_alerted_at` contract

### 4.1 Event creation transaction (PROPOSED)
Per D4/D2/D10/D11, the sweep's per-batch transaction is the only new writer of `sla_alerted_at` and does all of the following atomically before commit:
1. Select and lock up to `min(200, remaining_cap)` eligible findings `FOR UPDATE OF f SKIP LOCKED` with strict `due_date < :now` and scope `status IN ('open','in_progress')`, `due_date IS NOT NULL`, `sla_alerted_at IS NULL` (Section 2.3).
2. For each finding: insert `sla_breach_events` row with snapshot columns and `ON CONFLICT (organization_id, finding_id, due_at) DO NOTHING RETURNING id`; on conflict log dedupe and skip child inserts.
3. For a newly inserted event: insert `sla_breach_deliveries` rows for the *snapshot* of currently active `slack`/`discord` integrations whose `min_severity` is met by the finding severity at this instant (`severity_meets_threshold`, verified `services/alerts/alerting_service.py:38-44`). Zero matches is valid (D1). `attempts=0`, `max_attempts=5`, `next_attempt_at = now`, `channel` snapshotted.
4. Optionally insert the in-app Alert (Section 5.4) in the same tx.
5. Update each claimed finding `sla_alerted_at = :now` (single app-clock UTC `now` for the batch), conditional on still being in scope, and verify affected rowcount equals claimed count.
6. Commit once. Any exception rolls back event, deliveries, alert and marker together.

**PROPOSED** events are immutable ledgers: no UPDATE path for `sla_breach_events` content; only cascade deletion (finding/org deletion or retention) removes them. Deliveries change state as in Section 5. The batch holds row locks only for these short DB statements; no network I/O occurs before commit. **VERIFIED** existing `_dispatch_finding_to_integrations` commits per integration around HTTP (`alerting_service.py:306-350`), which this design deliberately does not reuse for breach delivery.

### 4.2 `sla_alerted_at` contract across every interaction

`findings.sla_alerted_at` is a nullable `DateTime(timezone=True)` column (`backend/models/finding.py:156`) with no default; the partial sweep index requires `sla_alerted_at IS NULL` (`models/finding.py:48`). **VERIFIED** current literal writers are only `services/findings/sla_recalc.py` (`:488`, `:490`) and the reopen patch in `services/findings/sla.py` (`:522`); D4 adds the sweep module as the only new writer (and its allowlist entry will be added in that slice). **PROPOSED** semantics per interaction:

| Interaction | Verified current repo behavior | `sla_alerted_at` outcome (PROPOSED) | Event / delivery effect (PROPOSED) |
|---|---|---|---|
| **Insert (new finding)** | `upsert_finding()` persists due/SLA snapshot on insert (`services/findings/upsert.py:45-53`); new column has no default (`models/finding.py:156`) | Remains NULL. If inserted due_date is already past and status open, next sweep claims it and sets `now`. | Next sweep creates one event (unique org/finding/due_at) and deliveries snapshot; if due future, sweep later. |
| **Rescan / upsert existing finding** | Upsert updates only explicitly provided non-None fields; never touches status/assigned_to/due_date/suppression unless an escalation is passed; SLA columns change only on a severity escalation that makes the deadline earlier or fills a NULL deadline (`services/findings/upsert.py:55-61`) | Unchanged by ordinary rescan. Escalation patch does not contain `sla_alerted_at` (`services/findings/sla.py:578-587`), so a previously set marker is preserved. | No new event for same due_at (unique triple); if not yet alerted and deadline moved earlier into the past, next sweep uses the current due_date; event snapshot takes severity at that time. |
| **Reopen (`resolved`/`false_positive` → `open`)** | `apply_reopen()` re-evaluates anchored at `reopened_at` and sets `patch["sla_alerted_at"] = None` (`services/findings/sla.py:496-532`, `:522`); patch is applied via `setattr` by callers (test pattern `tests/v3/test_sla_recalc.py:718-729`) | Cleared to NULL by reopen in existing service (D4 preserves this; sweep is not involved). | Old pending deliveries for old event become `superseded` when `finding.due_date != event.due_at` at delivery re-check; new future deadline won't alert until breached; if reopen-produced deadline is already past, next sweep creates a new event for the new due_at (unless exact same due_at, then unique dedupe stamps marker and logs). |
| **Escalation (severity increase)** | `apply_severity_change()` returns a patch without `sla_alerted_at`; only escalations where new due is earlier and matched return a patch (`services/findings/sla.py:535-587`; docstring `:169-175` says patch never contains `sla_alerted_at` except reopen) | Preserved (never cleared); if it was NULL and escalation moves deadline into the past, next sweep alerts with new due_at and sets `now`. | Existing event's `severity`/`due_at` snapshots never rewritten; pending deliveries for an older due_at become `superseded` if due changed; no second alert for same marker once set. |
| **Recalculation / backfill baselining** | `_baseline_action()`: future new due → `"clear"`; due `<= now` and marker NULL → `"set"`; otherwise `None` (`services/findings/sla_recalc.py:158-172`). `_apply_finding()` clears `sla_alerted_at = None` (`:487-488`) or sets `sla_alerted_at = now` and increments `baselined` (`:489-491`). Initial backfill baselines instead of alerting. | Unchanged semantics (D4): recalculation/backfill keeps ownership of clear/set for baselining; sweep skips any row with marker non-NULL. | Baselining creates **no** breach event and no deliveries (no retroactive storm). Because marker is non-NULL for past-due rows, next sweep skips them. A later new deadline (new event triple) after a clear can alert. |
| **`accepted_risk`** | Status value is outside sweep scope (`status IN ('open','in_progress')`; actionable statuses verified `scripts/export_openapi.py:56-65`); current legacy immediate dispatch does still alert accepted-risk findings (`alerting_service.py:369-370`), but this feature's D12 excludes them. | No writer changes it on status change (no additional `sla_alerted_at` literal writers exist outside 1h list). | No new sweep event while accepted_risk. Existing pending deliveries are suppressed `finding_not_actionable` at delivery re-check. If later back to open/in_progress, eligibility depends on existing marker (NULL may alert; non-NULL waits for clear/baseline semantics). |
| **Severity downgrade** | `apply_severity_change()` returns `None` when new rank <= old rank (`services/findings/sla.py:554-557`); no SLA patch is applied. | Unchanged. | Existing event retains original severity snapshot and original recipient snapshot; no new event solely from downgrade. If marker is NULL and a future sweep creates the event, snapshot uses the current (downgraded) severity and snapshot matching uses current severity. |
| **Extended deadline** | Recalculation with future new due → `_baseline_action` returns `"clear"` (`sla_recalc.py:166-169`) and `_apply_finding` sets `sla_alerted_at = None` (`:487-488`). | Cleared for future deadline (D4 unchanged baseline semantics). | Old pending deliveries re-check finds `finding.due_date != event.due_at` → `superseded`. No alert until extended deadline passes; when it passes, sweep creates a new event whose `due_at` differs from the old one (new unique triple) and alerts again. |
| **Resolved / false_positive / dismissed** | Outside sweep scope; no writer of `sla_alerted_at`. Legacy process_finding_alerts skips dismissed (`alerting_service.py:369-373`). | Unchanged. | No new events; pending deliveries suppressed `finding_not_actionable` at delivery re-check. |
| **NULL `due_date`** | Sweep predicate requires `due_date IS NOT NULL` and index predicate includes it (`models/finding.py:46-50`); `is_breached()` returns False for NULL (`services/findings/sla.py:383-387`). | Unchanged. | No event (D12). |
| **Finding / asset / org deletion** | Findings deleted only by FK cascades from organization/asset (`models/finding.py:74-86`) and migration dedupe (`20261115...:144-155`); no HTTP delete for findings/assets/orgs (1d). | Row disappears; no marker maintenance needed. | Events → findings CASCADE; deliveries → events CASCADE (`ON DELETE CASCADE`). A mid-flight delivery completion UPDATE finds 0 rows, logs it, and does not error (D3/Section 5.8). |

**PROPOSED** guard invariant: apart from existing reviewed writers `services/findings/sla_recalc.py` and `services/findings/sla.py` and the new sweep module, no code writes `sla_alerted_at` (D4/D17(ii) allowlist, Section 10). In particular the delivery worker never reads or writes `findings.sla_alerted_at`.

---

## 5. Delivery worker, adapter, grouping, reaper, suppression and lease invariant

### 5.1 Schedule, flag, constants (PROPOSED)
- Add beat entry `"deliver-sla-breach-alerts"` in `workers/celery_app.py`: task `tasks.sla.deliver_sla_breach_deliveries`, schedule `60.0`, `options={"queue": "celery", "expires": 60}`. It is included/routed by the same `tasks.sla.*` route (`celery_app.py:77`; add module to `include` if in a new `tasks/sla_breach_tasks.py`). **PROPOSED** delivery cadence is 60s (D18 constants: cadence 60s; both sweep and delivery ticks use the cadence).
- If `settings.sla_breach_delivery_enabled` is false, the task logs/metrics disabled and returns without DB writes or HTTP. Pending deliveries accumulate; in-flight work from an already-running task may finish (flag is checked at task start). When re-enabled, pending rows are claimed and expired delivering leases are reaped.
- Constants (D18, code): `LEASE_SECONDS = 300`, `MAX_ATTEMPTS = 5`, `DELIVERY_CADENCE_SECONDS = 60`, `DELIVERY_LOCK_TIMEOUT_MS = 2000`, `MAX_INDIVIDUAL_PER_INTEGRATION_TICK = 5`, `GROUP_TOP_N = 10`, `DELIVERY_PER_TICK_CAP = 5000` (PROPOSED; UNRESOLVED value), backoff base 60s/cap 3600s/jitter per D8.
- No DB transaction is open during HTTP: each step (reap, claim/pre-check, completion) is its own short transaction; network calls occur after claim commit and before completion transaction.

### 5.2 Reaper (runs at the start of each delivery tick, PROPOSED)
```sql
SET LOCAL lock_timeout = '2000ms';
UPDATE sla_breach_deliveries AS d
SET status = CASE WHEN d.attempts >= d.max_attempts THEN 'failed' ELSE 'pending' END,
    lease_token = NULL,
    lease_expires_at = NULL,
    claimed_by = NULL,
    next_attempt_at = CASE
        WHEN d.attempts >= d.max_attempts THEN d.next_attempt_at
        ELSE :now + make_interval(secs => LEAST(3600, 60 * power(2, GREATEST(d.attempts - 1, 0))))
    END,
    last_error = COALESCE(d.last_error, 'lease_expired'),
    updated_at = :now
WHERE d.id IN (
    SELECT r.id FROM sla_breach_deliveries AS r
    WHERE r.status = 'delivering' AND r.lease_expires_at <= :now
    ORDER BY r.lease_expires_at, r.id
    LIMIT :reaper_batch
    FOR UPDATE SKIP LOCKED
)
RETURNING d.id, d.status, d.attempts;
```
**PROPOSED** semantics: each lease represents one attempt, and `attempts` was incremented once on claim (D7). The reaper counts that attempt by inspecting `attempts`; if `attempts >= max_attempts` it moves to terminal `failed`; otherwise it returns to `pending` with backoff (jitter may be applied in code instead of the SQL expression above; tests can inject RNG) and `last_error` remains the pre-crash error or `lease_expired`. `lease_token`/`lease_expires_at`/`claimed_by` are cleared. Rows deleted concurrently are absent; 0 rows updated is normal. Reaper is bounded (e.g. `reaper_batch` constant, PROPOSED 500; UNRESOLVED value) and emits reaped/failed metrics/logs with opaque delivery ids. Reaper runs even if there are no pending rows; on crash during reap the tx rolls back and the next tick repeats safely.

### 5.3 Claim, pre-send re-check and grouping (PROPOSED)
**Candidate discovery** (short read tx, global due pending, bounded):
```sql
SELECT d.organization_id, d.integration_id,
       count(*) AS due_count, min(d.next_attempt_at) AS oldest_due
FROM sla_breach_deliveries AS d
WHERE d.status = 'pending' AND d.next_attempt_at <= :now
GROUP BY d.organization_id, d.integration_id
ORDER BY oldest_due, d.integration_id;
```
**Per-integration claim transaction** (one tx per integration, committing before HTTP):
1. `SET LOCAL lock_timeout = '2000ms';`
2. Lock the integration row in-tenant, skipping if another worker is claiming it:
   ```sql
   SELECT id, organization_id, channel, is_active, webhook_url
   FROM alert_integrations
   WHERE id = :integration_id AND organization_id = :organization_id
   FOR UPDATE SKIP LOCKED;
   ```
   If no row (deleted concurrently; its deliveries would have cascaded) or lock skipped, move on.
3. **D10 pre-send re-check inside this tx**, using the locked integration/finding/event rows:
   - Integration exists, `is_active IS TRUE`, credential readable (`_unreadable_credential()` verified `services/alerts/alerting_service.py:291-304`, treating `UndecryptableSecret` as unreadable). Otherwise mark all currently due pending deliveries for this integration `status='suppressed'`, `suppressed_reason='integration_unavailable'`, `attempts` unchanged, `updated_at=:now`, clear lease columns (no HTTP). Commit and continue.
   - For each due delivery for this integration (bounded claim bucket): load its event (`due_at`, snapshot) and current finding (`status`, `due_date`). If finding is missing (rare orphan) or status not in `('open','in_progress')` (accepted_risk/dismissed), suppress `finding_not_actionable`; if `finding.due_date != event.due_at` (exact timestamptz equality), suppress `superseded`. Suppression leaves `attempts` unchanged and never claims a lease.
   - If integration row is locked, select due deliverable rows up to the bucket limit with `FOR UPDATE SKIP LOCKED` ordered `(next_attempt_at, id)` and update them in the same tx:
     ```sql
     UPDATE sla_breach_deliveries
     SET status = 'delivering',
         attempts = attempts + 1,
         lease_token = :lease_token,
         lease_expires_at = :now + interval '300 seconds',
         claimed_by = :worker_id,
         updated_at = :now
     WHERE id = ANY(:ids)
       AND status = 'pending'
       AND next_attempt_at <= :now
     RETURNING id, event_id, integration_id, attempts, max_attempts;
     ```
     `lease_token` is a fresh UUID per claim bucket (shared by rows sent under one integration message decision; completion still filters `id` AND `lease_token`). To make the per-integration per-tick grouping atomic, any due pending rows for the same integration left outside this claim bucket (beyond the remaining per-tick cap) have `next_attempt_at = GREATEST(next_attempt_at, :now + interval '60 seconds')` in the same tx, so another concurrent worker will not start a second group for the same integration in the same tick bucket. New deliveries created later by a concurrent sweep tick are a documented edge (Section 12); normal single-worker cadence has one tick per 60s.
4. Commit claim tx. Deliveries are now `delivering` with a lease; integration row lock is released before HTTP.
5. **Grouping decision (D11)**: let `k` = claimed deliverable rows for this integration in this claim bucket.
   - `k <= 5`: send one individual message per delivery sequentially (`k` HTTP requests). Record each completion separately so one channel failure does not roll back others; each still uses its own lease token/id conditional update.
   - `k > 5`: send **one grouped message** containing the count `k` and the top 10 events by severity (severity rank critical > high > medium > low > info; tie-break by oldest `due_at`, then event id; payload carries only viewer-safe fields: severity, title, due_at, count; see 5.5). All `k` rows are completed together in one transaction with the same outcome; on success all become `delivered`; on retryable failure all are charged the attempt (already counted on claim) and retried together with a shared `next_attempt_at`/error; on permanent failure all become `failed`; rows already at `attempts >= max_attempts` transition to `failed` while remaining group rows retry (edge documented; all group rows receive the same error/http status). No per-event delivery row is merged or deleted; the ledger retains one row per event/integration.
   - **Lease worst-case**: `k <= 5` individual HTTP calls × 10s timeout (`_WEBHOOK_TIMEOUT`, verified `alerting_service.py:33`) = ≤50s plus egress validation/DNS overhead; grouped = 1 HTTP call ≤10s. With `LEASE_SECONDS=300` there is ≥250s margin; a test/constant assertion must enforce `MAX_INDIVIDUAL_PER_INTEGRATION_TICK * HTTP_TIMEOUT_SECONDS + safety_margin < LEASE_SECONDS`. **UNRESOLVED**: measure worst-case DNS/validation latency; if it can approach the margin, reduce individual batch or increase lease.

### 5.4 In-app Alert per event (D11 conditionally adopted, PROPOSED)
**VERIFIED** an `Alert` row can represent a breach without schema change via `organization_id` (required), `asset_id` (nullable), `title`, `severity`, `message` (typed JSON string precedent `alerting_service.py:407-418`) and `read/created_at/updated_at` (`models/alert.py:18-55`). **PROPOSED** insert one `Alert` per newly created breach event in the same sweep transaction:
```python
Alert(
    organization_id=finding.organization_id,
    asset_id=finding.asset_id,
    title=f"SLA breach: {finding.title}",
    severity=finding.severity,
    message=json.dumps({
        "type": "sla_breach",
        "event_id": event.id,
        "finding_id": finding.id,
        "due_at": finding.due_date.isoformat(),
    }),
    created_at=now, updated_at=now,
)
```
Limitations recorded: no FK/finding link, no dedupe beyond event uniqueness, not deleted when finding resolved (only on asset/org cascade), exposed as a raw JSON string by existing `GET /api/v1/alerts` (`app/api/v1/alerts.py:35-79`, requires `FINDING_READ`). Zero-integration events still get one in-app Alert. If maintainer prefers no JSON-message usage, this step can be deferred without affecting outbox schema (status **UNRESOLVED** for sign-off).

### 5.5 Single-attempt channel adapter interface and outcome mapping (PROPOSED)
Create (suggested) `backend/services/alerts/sla_breach_adapters.py`; do not alter existing public sender signatures/behavior (`send_slack_alert`, `send_discord_alert`, `_post_with_retry` remain the legacy path; verified 1b). Refactor a lower-level one-attempt helper (or add `_post_once` using `validate_webhook_url` + `fetch_url_validated(method="POST", timeout=10.0, max_redirects=0)` returning `FetchResult` status/headers/body, verified `utils/egress.py:148-154, 191-272, 296-321`) while keeping legacy defaults `_WEBHOOK_MAX_RETRIES=2` and bool return unchanged.

```python
@dataclass(frozen=True)
class DeliveryResult:
    outcome: Literal["delivered", "retryable", "permanent"]
    http_status: int | None = None
    error_code: str | None = None          # sanitized enum, e.g. "http_429", "timeout", "egress_blocked"
    retry_after_seconds: int | None = None

class BreachChannelAdapter(Protocol):
    channel: str
    async def send(self, *, integration, payload: dict, grouped: bool) -> DeliveryResult: ...
```
- **Payloads**: individual message built from event snapshot (`severity`, `title`, `due_at`, viewer-safe `finding_summary`; no raw secret/webhook URL; no descriptions unless summary includes them); grouped message formatted per channel (Slack blocks / Discord embeds) with count `k` and top 10 by severity; respect channel payload size limits with deterministic truncation retaining count/top items; builders can reuse/factor existing Slack/Discord payload structure (`alerting_service.py:115-172, 260-288`).
- **Outcome mapping (D8)**:
  - `delivered`: HTTP 2xx (`200-299`).
  - `retryable`: network/timeout/connection/TLS transport exceptions; HTTP 5xx; HTTP 408; HTTP 429 (parse `Retry-After` response header from `FetchResult.headers`; accept delta-seconds or HTTP-date, clamp to `[0, 3600]`; if invalid/absent use normal backoff). `error_code` sanitized; `http_status` recorded.
  - `permanent`: other 4xx; blocked egress (`EgressBlocked` from `validate_webhook_url`/`fetch_url_validated`); unexpected 3xx (redirects refused with `max_redirects=0`); unreadable secret (handled as `integration_unavailable` suppression before send, or `secret_unreadable` permanent if encountered at adapter boundary); malformed integration settings.
  - `last_error` storage is always a sanitized code/short phrase, never a URL, token, auth header or raw exception string (existing `_log_host`/type-only pattern at `alerting_service.py:54-62, 89-99` is reference); never log webhook URL or secret. Jira and EMAIL are not dispatched (D9).
- **Backoff (D8, PROPOSED)**: for a retryable failure with `attempts` (already incremented on claim):
  `base = min(3600, 60 * 2 ** max(attempts - 1, 0))`; jitter multiplier uniform in `[0.5, 1.0]` (or equal jitter) applied and capped at 3600; if 429 has bounded `Retry-After`, use `max(retry_after, jittered_backoff?)` — design choice: honor `Retry-After` as the delay when present (clamped 0..3600), else jittered backoff. If `attempts >= max_attempts` → terminal `failed` (no pending), else `pending` with `next_attempt_at = completed_at + delay`. On `failed`, `next_attempt_at` can remain previous value or be set to now; no further claims because status is failed.

### 5.6 Completion transaction and conditional UPDATE (PROPOSED)
```sql
UPDATE sla_breach_deliveries
SET status = :new_status,                 -- delivered | failed | pending
    delivered_at = CASE WHEN :new_status = 'delivered' THEN :now ELSE delivered_at END,
    last_http_status = :http_status,      -- nullable
    last_error = :sanitized_error,        -- NULL on delivered
    next_attempt_at = :next_attempt_at,   -- used only for pending retry; unchanged otherwise
    lease_token = NULL,
    lease_expires_at = NULL,
    claimed_by = NULL,
    updated_at = :now
WHERE id = :id
  AND status = 'delivering'
  AND lease_token = :lease_token
RETURNING id;
```
- For a group, run one UPDATE over all claimed ids with the shared `lease_token` (or per-id update in one tx) and compare returned count to expected; log a structured warning with opaque ids when fewer/0 rows returned. **VERIFIED** D3 requires tolerating 0 rows (row deleted mid-flight via finding/asset/org/integration cascade) and logging it; completion must not retry HTTP or throw for missing rows.
- Success clears error fields; permanent sets `status='failed'` with sanitized error/http; retryable sets `pending`/next_attempt_at unless attempts >= max_attempts then failed. Group failure retries all non-exhausted group rows together with shared `next_attempt_at`/error; group success marks all delivered.
- 0-row updates occur when lease was reaped (slow worker past 5 min) or the row was cascade-deleted; late worker must not overwrite new lease because `lease_token` differs. Metrics/log `delivery_completion_missing`.
- **Duplicate window (documented)**: crash after HTTP success but before completion, or network timeout where receiver committed, leaves delivering until lease expiry; reaper returns pending and a later attempt resends. Slack/Discord webhooks have no idempotency key; at-least-once delivery with documented possible duplicates is accepted; never claim exactly-once.

### 5.7 Suppression behavior table (PROPOSED, D10)
| Condition at pre-send re-check | Delivery result | Reason value | Attempt count / HTTP |
|---|---|---|---|
| Integration deleted | Row already gone via FK CASCADE (no HTTP); completion 0 rows if mid-flight | n/a | No HTTP; log if mid-flight |
| Integration inactive, unreadable credential, or non-Slack/Discord snapshot | `suppressed` | `integration_unavailable` | Attempts unchanged; no HTTP |
| Finding missing or status not `open`/`in_progress` (incl. accepted_risk, resolved, false_positive) | `suppressed` | `finding_not_actionable` | Attempts unchanged; no HTTP |
| `finding.due_date != event.due_at` (extended/changed deadline, reopened new deadline) | `suppressed` | `superseded` | Attempts unchanged; no HTTP |
All suppressions are recorded in the same short claim/pre-check transaction, emit metrics `suppressions_total{reason}` and structured log, and never call HTTP. If state changes after claim commit during HTTP, the in-flight message may still be delivered (race window); completion records the HTTP outcome or 0 rows if deleted — no retraction.

---

## 6. Rollout plan, kill switches, runbook and rollback (PROPOSED)

### 6.1 Kill switches and expected states
| Flags (`Settings` bool, default `False`) | Sweep task | Delivery task | Result |
|---|---|---|---|
| `SLA_BREACH_SWEEP_ENABLED=false`, `SLA_BREACH_DELIVERY_ENABLED=false` | returns immediately; no DB writes | returns immediately; no DB writes/HTTP | Safe deploy state. |
| sweep=true, delivery=false | creates events + pending deliveries + markers (and in-app Alerts if adopted) | no claims/HTTP; existing in-flight only | Inspection state (D16); events accumulate as pending (D6). |
| sweep=true, delivery=true | sweeps | reaps, claims, sends, retries | Normal operation. |
| sweep=false, delivery=true | no new events | drains pending/retries | Emergency stop of new event creation while finishing backlog; rollback generally flips delivery off first. |
Both flags are read from `Settings` at process start (**VERIFIED** settings pattern `backend/app/core/config.py:41-45`); changing env requires restarting Celery worker(s) (and API process if needed for display) to take effect. Code-level constant fallback can be added for tests; tests monkeypatch settings/flags directly. **UNRESOLVED**: whether ops wants hot reload without worker restart; not proposed for v1.

### 6.2 Ordered runbook (D16, PROPOSED)
All steps are operator actions executed during implementation rollout, not this design round:
1. **Deploy migrations and code with both flags off** (`SLA_BREACH_SWEEP_ENABLED=false`, `SLA_BREACH_DELIVERY_ENABLED=false`). Migrations: prerequisite unique-index migration A (`CREATE UNIQUE INDEX CONCURRENTLY` + `ADD CONSTRAINT ... USING INDEX`, verified precedent `20261115...:163-170`) then migration B (tables/indexes). **VERIFIED** existing backfill script usage `DATABASE_URL=... backend/venv/bin/python scripts/backfill_sla.py` and options `--org-id`, `--dry-run`, `--batch-size` (`scripts/backfill_sla.py:15-19, 123-145`). Confirm single Alembic head and clean startup; workers stay on flags false.
2. **Run `scripts/backfill_sla.py` for all organizations** (no `--org-id`; optionally dry-run first). This seeds default policies/backfills due dates and baselines according to existing recalculation rules (`services/findings/sla_recalc.py` baseline contract Section 4.2). It does not create breach events/deliveries (tables new; sweep off) and does not send HTTP.
3. **Run read-only check for unflagged overdue findings in sweep scope**: new small script **PROPOSED** `scripts/baseline_sla_breach_alerts.py` (a script option in an existing script is an alternative; a dedicated tiny script keeps concerns separate). Default/`--dry-run` mode is read-only, per-org counts of findings matching exact sweep predicate: `status IN ('open','in_progress') AND due_date IS NOT NULL AND due_date < now AND sla_alerted_at IS NULL`, with optional `--org-id`; output counts and sample opaque finding ids only. (This read-only check is step 3 and also the pre-apply view.)
4. **Baseline those flagged findings**: same script `--apply` sets `sla_alerted_at = now()` in bounded batched transactions (constant batch, e.g., 200 or reuse existing batch convention; `SET LOCAL lock_timeout`), condition `sla_alerted_at IS NULL` + exact sweep scope; idempotent (re-run updates 0), no events/deliveries/HTTP, logs counts. Because this script writes the literal `sla_alerted_at`, it must be added to the D17(ii) scripts allowlist in the slice that adds it (Section 10). This prevents first-sweep flood of historical breaches (D16).
5. **Enable sweep with delivery off**: set `SLA_BREACH_SWEEP_ENABLED=true`, keep `SLA_BREACH_DELIVERY_ENABLED=false`; restart workers. Observe sweep metrics/logs (`sweep_runs_total{outcome="completed"}`, duration), event/pending counts via read-only summary API/UI or DB; confirm no HTTP deliveries are attempted (delivery flag off) and no unexpected mass creation; inspect a sample of events/deliveries (snapshot severity/recipient channels/status pending).
6. Re-run the read-only baseline check once more before enabling delivery if a delay occurred; if new historical overdue rows remain unflagged and unbaselined, apply baseline (new live breaches after sweep enable are expected to produce events; document intentional behavior).
7. **Enable delivery**: set `SLA_BREACH_DELIVERY_ENABLED=true`; restart workers. Monitor `deliveries_total{channel,outcome}`, pending gauge/oldest-pending age, failed counts, lease reaps, suppressions, structured logs; verify pending drains and channels receive messages; check existing Alerting page integration `last_error` if failure-visibility reuse is adopted (Section 8).
8. **Rollback**: flip `SLA_BREACH_DELIVERY_ENABLED=false` first (stops new claims/HTTP; in-flight single request may finish; pending accumulates) and `SLA_BREACH_SWEEP_ENABLED=false` (stops new events); restart workers. Existing pending/delivering rows remain; re-enabling continues safely (leases reaped after expiry). Rollback does not require schema downgrade; code rollback with flags off is safe. Dropping tables via downgrade B should only be done after explicit decision to discard alert ledger and with flags off; downgrade order B then A (Section 3.6); document data loss.
- **First-sweep-flood guard**: baseline steps 3–4 plus per-tick caps (2000 sweep / 5000 deliveries per tick PROPOSED) and delivery grouping (≤5 individual per integration per tick; one grouped message beyond) bound any burst; delivery-off inspection step gives an explicit gate before any webhook traffic.

---

## 7. API contract, permissions, UI scope and matrices (PROPOSED)

### 7.1 Read-only routes (D13)
Mount under existing `/api/v1/alerting` router (`backend/app/api/v1/alerting.py:27`, included via `backend/app/api/v1/router.py:30` with `/v1`; all routes require `Permission.ALERT_MANAGE` at `alerting.py:29`). Add a new read-only sub-router or routes in `alerting.py`; no mutating routes (no retry/cancel/replay).

| Method & path | Permission | Query/path params | Success response (200) |
|---|---|---|---|
| `GET /api/v1/alerting/sla-breach-events` | `ALERT_MANAGE` | `page` (int >=1, default 1), `page_size` (int 1..100, default 20), `status` (enum: `pending`, `delivered`, `failed`, `suppressed`, `no_recipients`), `severity` (string, exact snapshot match), `since` (ISO-8601 datetime, filtered `created_at >= since`), all optional | `SlaBreachEventListResponse`: `{total: int, page: int, page_size: int, items: [SlaBreachEventListItem]}` (pagination shape mirrors existing `GET /alerts` `app/api/v1/alerts.py:62-79`) |
| `GET /api/v1/alerting/sla-breach-events/summary` | `ALERT_MANAGE` | optional `since` | `SlaBreachSummaryResponse`: `{events: {total, pending, delivered, failed, suppressed, no_recipients}, deliveries: {total, pending, delivering, delivered, failed, suppressed}, oldest_pending_at: datetime|null}` |
| `GET /api/v1/alerting/sla-breach-events/{event_id}` | `ALERT_MANAGE` | integer `event_id` path | `SlaBreachEventDetailResponse` (event snapshot fields + `deliveries: [SlaBreachDeliveryResponse]` ordered by `id`) |

Route ordering note: register `/sla-breach-events/summary` before `/sla-breach-events/{event_id}` so `summary` is not captured by the path parameter.

**Proposed schemas** (Pydantic response models; strict allowlist, no raw integration config):
- `SlaBreachEventListItem`: `id`, `finding_id`, `asset_id`, `asset_name`, `title`, `category`, `severity`, `due_at`, `policy_version_id`, `rule_key` (string UUID or null), `status` (derived event status), `created_at`.
- `SlaBreachEventDetailResponse`: all list fields plus `finding_summary` (JSONB snapshot object) and `deliveries`.
- `SlaBreachDeliveryResponse`: `id`, `event_id`, `integration_id`, `integration_name` (nullable join; safe because caller has `ALERT_MANAGE`), `channel`, `status`, `attempts`, `max_attempts`, `next_attempt_at`, `last_http_status`, `last_error` (sanitized stored value), `delivered_at`, `suppressed_reason`, `created_at`, `updated_at`.
- **Never exposed**: `webhook_url` (masked or otherwise), encrypted `secret`, `jira_api_token`, raw exception strings, any URL/token in `last_error`. Existing integration endpoints mask URLs (`app/api/v1/alerting.py:81-84`; `_mask_webhook_url` at `:164`), but the new schemas simply omit all integration config fields. API list/detail tests assert forbidden keys are absent.

**Derived event status (PROPOSED, used by list `status` filter and summary)**: computed from child deliveries with precedence:
1. `no_recipients`: zero delivery rows;
2. `failed`: at least one delivery `status='failed'`;
3. `pending`: no failed, at least one delivery `status IN ('pending','delivering')`;
4. `delivered`: no failed/pending, at least one `delivered` (any remaining are `suppressed`);
5. `suppressed`: otherwise (all deliveries `suppressed`).
Query implementation via `EXISTS`/`NOT EXISTS` on `sla_breach_deliveries` (no event status column, avoids rollup races); list filter translates each status to its boolean predicate; summary counts computed with conditional aggregates. Performance/index use checked in EXPLAIN checklist 2.7 (UNRESOLVED).

**Errors (PROPOSED)**: existing error envelope `{"error": {"code", "message", "details"}}` (as documented in `backend/scripts/export_openapi.py:28-31`); 401 unauthenticated; 403 `ForbiddenError` when missing `ALERT_MANAGE`; 404 identical `NotFoundError` for unknown or other-org `event_id` (tenant pattern); 422 for invalid `page`/`page_size`/`status`/`since` (naive datetime rejected or normalized — choose reject/normalize in implementation; PROPOSED require timezone-aware ISO or normalize UTC); no audit entries for GETs (read-only; existing `record_audit` is used on mutation routes, verified action names `alerting.integration_created` etc. in `app/api/v1/alerting.py:233,324,355,451,507,533,563`).

### 7.2 RBAC and tenant matrix registration (PROPOSED)
- **VERIFIED** `Permission.ALERT_MANAGE = "alert:manage"` (`backend/app/core/permissions.py:26`); `_ALERT_ADMIN_DEP = require_permissions_dep(Permission.ALERT_MANAGE)` (`app/api/v1/alerting.py:29`); viewer/analyst permissions lack it and admin has all permissions (`app/core/permissions.py:33-56`); API-key scopes intersect role permissions (`:59-85`). Register all three routes in `backend/tests/v3/test_rbac_matrix.py` `EXPECTED` mapping to `frozenset({Permission.ALERT_MANAGE})` (existing alerting entries at `:113-123`); add behavior assertions viewer/analyst 403, admin 200, scoped API-key matrix.
- **VERIFIED** tenant matrix introspects all `/api/*` routes and fails on uncovered routes (`backend/tests/v3/test_tenant_matrix.py:1-8`); lists `NO_TENANT_DATA` (`:20-32`), `COVERED_ELSEWHERE` (`:42-90`), `COVERED_ID_ROUTES` (`:91-115`). Register list/summary in `COVERED_ELSEWHERE` with a dedicated `test_sla_breach_events_api.py` proving org A cannot see org B markers/counts, and `{event_id}` in `COVERED_ID_ROUTES` with cross-org identical 404; also ensure any new route passes `test_route_table_complete`.
- **OpenAPI/docs**: run `make openapi` (`backend/scripts/export_openapi.py:1-6`) to regenerate `docs/openapi.json` and `docs/API.md`; `backend/tests/v3/test_openapi_docs.py:31-48` fails on drift. Update `docs/SLA.md` (currently states no breach alerts exist, `docs/SLA.md:253`) and add runbook/API notes in the implementation slice; not modified this round.

### 7.3 UI scope (PROPOSED)
- Existing page `frontend/src/pages/Alerting.tsx` (component `:21`; header `:208-213`; existing integration cards `:215-...`) gets a read-only **"SLA Breach Alerts"** section/card below the existing configuration cards: summary counts (`events` and `deliveries` by status, oldest pending age), filters `status`, `severity`, `since`, paginated event table, and a detail panel/modal showing snapshot fields and delivery rows (channel, status, attempts/max, next_attempt_at, last_http_status, sanitized last_error, suppressed_reason; image-free text). Show a warning banner when `failed > 0` or `oldest_pending_at` exceeds a display threshold (PROPOSED e.g. 5 minutes) — ties to Section 8 admin failure visibility. No retry/cancel/replay buttons or calls. Add API client functions/types in `frontend/src/lib/api.ts` / `frontend/src/lib/types.ts` following existing `api.listAlertIntegrations` usage (`frontend/src/pages/Alerting.tsx:52`) and `frontend/src/lib/alerting.ts` helpers; add frontend unit tests near `frontend/src/lib/alerting.test.ts` for formatting/status badges if applicable. Never render webhook URLs or secrets (not present in responses).

---

## 8. Observability (PROPOSED)

### 8.1 Metrics (low cardinality; add to `backend/metrics/prometheus.py`, `sentinelasm_*` naming per existing `:3-31`)
| Metric | Type | Labels | Meaning/update point |
|---|---|---|---|
| `sentinelasm_sla_breach_sweep_runs_total` | Counter | `outcome` (`completed`, `error`) | One per sweep task invocation; increment `error` on uncaught task error and `completed` on normal finish (cap reached or drained). |
| `sentinelasm_sla_breach_sweep_duration_seconds` | Histogram | none | Sweep task wall time; buckets tuned around 60s cadence. |
| `sentinelasm_sla_breach_events_created_total` | Counter | none | Incremented per inserted event in sweep tx (not on dedupe conflict). |
| `sentinelasm_sla_breach_deliveries_total` | Counter | `channel` (`slack`, `discord`), `outcome` (`delivered`, `retryable`, `permanent`, `suppressed`, `lease_reaped`) | Per delivery row outcome transition; grouped send still increments per ledger row (so counts reflect events notified). |
| `sentinelasm_sla_breach_deliveries_pending` | Gauge | none | Global count of `status='pending'` deliveries; refreshed by delivery tick query (and optionally on claim/completion). |
| `sentinelasm_sla_breach_oldest_pending_age_seconds` | Gauge | none | `now - min(next_attempt_at)` (or `created_at`) among pending deliveries; 0/none when zero. |
| `sentinelasm_sla_breach_lease_reaps_total` | Counter | `result` (`requeued`, `failed`) | Reaper transitions. |
| `sentinelasm_sla_breach_suppressions_total` | Counter | `reason` (`integration_unavailable`, `finding_not_actionable`, `superseded`) | Pre-send suppressions. |
All labels are fixed small enums; **no** `organization_id`, finding/event/delivery/integration ids in metric labels (avoids high cardinality). Pending/oldest gauges are computed in one aggregate query per delivery tick. **UNRESOLVED (deployment/process)**: `/metrics` is served by the API process (`main.py:98-104`) with deny-by-default CIDR/bearer gate (`main.py:71-96`); existing Celery metrics are registered in worker processes (`metrics/celery_metrics.py:1-12`). Confirm how worker-process metrics are scraped in deployment (per-worker Prometheus targets or prometheus_client multiprocess directory); metrics emitted only in a worker are not visible from the API `/metrics` endpoint without that configuration. `/health` stays static: **VERIFIED** returns `{"status": "ok"}` only (`main.py:65-68`).

### 8.2 Structured logs (PROPOSED)
Use existing `logger` convention (`utils.logger`) with event names and opaque ids; never log webhook URLs, tokens, auth headers, raw HTTP bodies, or raw exception text. Suggested events/fields:
- Sweep: `sla_breach_sweep_started` (`tick_id`), `sla_breach_batch_claimed` (`organization_id`, `claimed_count`, `batch_seq`), `sla_breach_event_created` (`event_id`, `finding_id`, `organization_id`, `due_at`, `recipient_count`), `sla_breach_event_dedupe` (`finding_id`, `due_at`), `sla_breach_sweep_finished` (`tick_id`, `processed`, `batches`, `duration_ms`, `outcome`); lock timeouts as warning `sla_breach_batch_lock_timeout` (`organization_id`). No finding descriptions/secrets; IDs are opaque.
- Delivery: `sla_breach_delivery_claim` (`integration_id`, `claimed`, `grouped: bool`), `sla_breach_delivery_completed` (`delivery_id`, `event_id`, `integration_id`, `channel`, `status`, `http_status`), `sla_breach_delivery_retry` (`delivery_id`, `attempts`, `next_attempt_at`, `error_code`), `sla_breach_delivery_failed` (`delivery_id`, `error_code`), `sla_breach_delivery_suppressed` (`delivery_id`, `reason`), `sla_breach_delivery_completion_missing` (`delivery_id`, `event_id`, expected/updated row counts), `sla_breach_lease_reaped` (`delivery_id`, `attempts`, `result`), `sla_breach_grouped_send` (`integration_id`, `count`, `outcome`).
- All error strings stored/logged are sanitized codes/short phrases; `last_error` column holds only these sanitized values.

### 8.3 How an admin learns the sweep or delivery is failing (no new table)
- **Delivery failing**: the D13 read-only summary and detail APIs plus the Alerting page section (7.3) show `deliveries.failed > 0`, `pending` backlog, `oldest_pending_at` age, and per-delivery sanitized `last_error`/`last_http_status`/suppressed reasons; the UI warning banner surfaces failed/age thresholds. In addition, **PROPOSED** the delivery worker updates existing `alert_integrations.last_error` / `last_error_at` with a sanitized code on delivery failure and clears them on a later successful delivery (and sets `last_triggered_at` on delivered), reusing existing columns (`models/alert_integration.py:85-91`) and the existing Alerting page display of “Delivery failing” (`frontend/src/pages/Alerting.tsx:260-267`; legacy pattern `_record_delivery`, `alerting_service.py:391-423`). No new table/column. **UNRESOLVED**: this shares columns with legacy immediate alerting; if maintainers do not want coupling, omit the integration-column update and rely on the summary/UI + per-delivery error. Optionally insert an in-app failure Alert into existing `alerts` (no schema change, JSON `message` type e.g. `sla_breach_delivery_failed`, first-failure streak/rate-limited per integration) — same no-schema mechanism as 1c; not required for v1.
- **Sweep failing**: emit `sweep_runs_total{outcome="error"}`/duration/logs and rely on existing Celery task metrics (`CELERY_TASKS` with task name/status failed; `metrics/celery_metrics.py:56-62`) plus an external Prometheus/Grafana alert rule (e.g. error increase or no `completed` outcome for >120s while flag enabled). `/health` remains static (`main.py:65-68`) and does not expose sweep state (per requirement). Because the sweep task is global (not org-scoped), an in-app org-scoped Alert cannot cleanly represent global sweep failure without schema/org convention; **UNRESOLVED fallback**: if maintainers require in-app visibility without external metrics, add a minimal heartbeat table/row (e.g. `sla_breach_sweep_state` with last_success_at/error) or extend worker heartbeat infrastructure — proposed minimal addition only if metrics alerting is judged insufficient. No table is added in this design.

---

## 9. Retention and org/finding/integration deletion behavior (PROPOSED)

### 9.1 Retention (D15)
- Constants via retention-task pattern: `SLA_BREACH_DELIVERED_RETENTION_DAYS = 90`, `SLA_BREACH_FAILED_RETENTION_DAYS = 180` defined in code in `backend/tasks/retention_tasks.py` (D18 says code constants initially; alternative Settings fields like existing `retention_*` at `config.py:219-224` rejected initially for config drift, noted UNRESOLVED sign-off). Integrate into `purge_expired_records()` (`tasks/retention_tasks.py:117-166`) counts/log fields and dry-run support, keeping the existing daily `purge-expired-rows` beat entry (`workers/celery_app.py:97-101`; pattern verified 1d). Reuse bounded batching (`limit` from existing `retention_batch_size`) and one commit per pass (or per bounded purge call in the task), expire session after bulk delete, structured log counts.
- Purge eligibility (PROPOSED):
  - **Never purge** an event with any delivery `status IN ('pending','delivering')`, regardless of age (D15).
  - **Delivered/suppressed events** (no failed delivery; no pending/delivering): purge when `created_at < now - 90 days`. Events with **zero deliveries** (`no_recipients`) are terminal; PROPOSED treat like suppressed/delivered and purge at 90 days (**UNRESOLVED** since D15 text names delivered/suppressed; recommend 90 to avoid unbounded zero-recipient history).
  - **Failed events** (at least one `failed` delivery, no pending/delivering): purge when `created_at < now - 180 days`. Mixed delivered+failed events count as failed (180 days). Mixed suppressed+failed also failed (180).
  - A failed event with another delivery still pending/delivering is not purged until none are pending/delivering.
- Query sketch (bounded batch; deliveries cascade):
  ```sql
  SET LOCAL lock_timeout = '2000ms';
  WITH candidates AS (
      SELECT e.id
      FROM sla_breach_events AS e
      WHERE e.created_at < :delivered_cutoff            -- now - 90 days
        AND NOT EXISTS (
            SELECT 1 FROM sla_breach_deliveries AS d
            WHERE d.event_id = e.id AND d.status IN ('pending','delivering')
        )
        AND (
            (e.created_at < :failed_cutoff              -- now - 180 days
             AND EXISTS (SELECT 1 FROM sla_breach_deliveries AS d
                         WHERE d.event_id = e.id AND d.status = 'failed'))
            OR
            (e.created_at < :delivered_cutoff
             AND NOT EXISTS (SELECT 1 FROM sla_breach_deliveries AS d
                             WHERE d.event_id = e.id AND d.status = 'failed'))
        )
      ORDER BY e.created_at, e.id
      LIMIT :batch_limit
      FOR UPDATE OF e SKIP LOCKED
  )
  DELETE FROM sla_breach_events AS e USING candidates AS c WHERE e.id = c.id;
  ```
  Child deliveries are removed by `fk_sla_breach_deliveries_event ON DELETE CASCADE`. Retention test guard (`tests/v3/test_retention.py:340-359`) must be updated to include the new purge target table(s) in `targets`; the deliveries→events inbound FK is CASCADE, so it passes the guard. Race note: a delivery worker may hold/claim a delivery row concurrently; `FOR UPDATE OF e SKIP LOCKED` plus cascade is safe, and a mid-flight completion after deletion updates 0 rows and logs (D3), never fails the worker. Dry-run selects/counts without delete as existing pattern.
- **UNRESOLVED** performance: EXPLAIN retention candidate query (checklist 2.7 item 6); if event volume is large, consider a derived/denormalized terminal-state column later (out of v1 scope; would require migration).

### 9.2 Deletion behavior (org / asset / finding / integration)
- **Organization deletion** (only via direct DB/cascade; no HTTP route verified 1d): `organizations` delete cascades `findings` (`models/finding.py:74-79`), `sla_breach_events` (`organization_id` FK CASCADE), `sla_breach_deliveries` (`organization_id` plus event/integration FKs CASCADE), `alerts`, `alert_integrations`. No orphan events/deliveries; in-flight delivery completion returns 0 rows and logs. Existing org-cascade test (`test_sla_policy_migration.py:687-713`) pattern extended to assert new tables empty.
- **Asset deletion** (no HTTP route verified): cascades findings via `asset_id` CASCADE (`models/finding.py:81-86`); events deleted through finding composite FK CASCADE; deliveries through event CASCADE; in-app Alerts with that asset_id cascade via `assets.id` CASCADE (`models/alert.py:31-36`).
- **Finding deletion** (cascade or internal direct delete): events CASCADE via `fk_sla_breach_events_finding`; deliveries CASCADE via events; delivery worker suppression re-check treats missing finding as `finding_not_actionable` if encountered before cascade; in-app Alert (JSON message, no FK) is not removed by direct finding-only delete unless asset/org also deleted — documented limitation (Section 5.4).
- **Integration deletion** (existing route `DELETE /api/v1/alerting/integrations/{integration_id}`, verified `app/api/v1/alerting.py:336`): deliveries CASCADE via composite `fk_sla_breach_deliveries_integration`; events remain (history retained) and derived event status recomputes from remaining deliveries (zero remaining becomes `no_recipients`); pending deliveries for deleted integration disappear; in-flight completion 0 rows logs. Integration inactive/unreadable is not deleted; deliveries are suppressed `integration_unavailable` (Section 5.7).

---

## 10. Implementation slices (ordered, independently mergeable; all PROPOSED)

### Slice 0 — Hardening only (no migration, first merge)
**Goal (D17):** close the stale/abandoned recalculation resume hole and replace the narrow regex guard with a literal scanner.

**Files (expected):**
- `backend/services/findings/sla_recalc.py`
  - Add a helper (e.g. `_is_abandoned(run)`) recognizing `run.status == "failed" and run.error_detail == "abandoned"`.
  - **`execute_run`:** after acquiring the run row `FOR UPDATE` (`:604-609`) and before any mutation (`started_at` at `:619-620`, `status/error_detail` at `:622-623`), if abandoned: rollback/return the run unchanged, log/return; a redelivered task for an abandoned run is a no-op. Also make the initial read path (`:594-600`) avoid any mutation before the lock check (no `started_at`/status/error_detail clearing for abandoned).
  - **`_process_batch`:** immediately after locking the run row `FOR UPDATE` (`:534-539`) and before `run.status = "running"; run.error_detail = None` (`:547-548`), if abandoned: rollback and return finished/stop without writing (no marker clear, no finding writes, no cursor/status changes). This covers a live worker that passed `execute_run` before another caller marked the run abandoned; it stops at its next batch. **VERIFIED** abandonment marker is written by `create_run()` when stale: `active.status = "failed"; active.error_detail = "abandoned"; active.finished_at = now` (`services/findings/sla_recalc.py:280-298`, exact `:283-285`).
  - Preserve ordinary failed-run resume: `status='failed'` with any `error_detail` other than `'abandoned'` (e.g. lock-timeout path covered by existing `tests/v3/test_sla_recalc.py:656-690`) still resumes, and its `error_detail` may be cleared as before. Never clear the literal `abandoned` marker on any resume attempt.
- `backend/tasks/sla_tasks.py`: update docstring (`:7-8`) to document that abandoned runs are a no-op and ordinary failed runs resume; wrapper behavior otherwise unchanged (`:22-31`).
- Guard replacement: remove/replace `test_sla_alerted_at_writes_are_confined` (`backend/tests/v3/test_sla_finding_integration.py:1204-1240`) with a scanner module/test (e.g. `backend/tests/v3/test_sla_alerted_at_guard.py`), scanning **literal `sla_alerted_at`** (any form) in non-test `.py` under `backend/app/`, `backend/services/`, `backend/tasks/`, `backend/scripts/`, and repo-root `scripts/` against an explicit allowlist of exact `(relative_path, stripped_line_text)` entries; scan `backend/migrations/` separately against its own explicit allowlist of the known occurrences (1h: `20261115...:44,196,197,231`, `20261206...:530`). Any new occurrence in a scanned root/migration fails until reviewed/allowlisted. `backend/models/finding.py` is outside D17's roots (**VERIFIED** it has literal at `:48,156`); note as accepted scope gap / optional follow-up to add `backend/models/` to scanner (**UNRESOLVED**, recommend adding).
  - Negative tests prove scanner catches each form in a synthetic temp tree/root (without writing repo source): direct attribute assignment (`finding.sla_alerted_at = ...`), dict literal (`{"sla_alerted_at": ...}`), `setattr(finding, "sla_alerted_at", ...)`, raw SQL string (`"UPDATE findings SET sla_alerted_at = :now"`), plus dict/setattr/SQL in an unallowlisted file fail; allowlisted reviewed lines pass (existing `sla_recalc.py` lines `:161,170,488,490` and `sla.py` `:173,522`; `scripts/` currently has none).
- Tests (`backend/tests/v3/test_sla_recalc.py` + guard test file): abandoned run cannot resume while a replacement is `pending`, `running`, or `completed` (redelivered task no-op; run remains `failed`/`abandoned`; `written`/`scanned` unchanged; no `started_at` mutation if untouched); a live worker stops at next batch after abandonment (two-session pattern `_second_session`, existing tests `tests/v3/test_sla_recalc.py:652-653, 670-680`; simulate stale run + `create_run` replacement while worker prepares next batch; assert next `_process_batch` returns without writes/status change); ordinary `failed` run with `error_detail='lock_timeout'` still resumes and completes (existing test plus marker preservation) ; guard scanner positives/negatives.

**Acceptance:** Slice 0 tests and existing SLA recalculation/integration test files pass; no schema/migration changes; abandoned marker never cleared; ordinary resume path unchanged; no other literal scanner gaps beyond documented models scope. **Rollback:** revert commit only; no DB/schema/data migration involved.

### Slice 1 — Schema, models and migrations (no runtime behavior)
**Files:**
- New migrations after head `d0e1f2a3b4c5`: prerequisite migration A (`uq_findings_org_id_id`, `uq_alert_integrations_org_id_id` via `CREATE UNIQUE INDEX CONCURRENTLY` + `ADD CONSTRAINT ... USING INDEX` inside `op.get_context().autocommit_block()`; invalid-index/retry handling documented) and migration B (`sla_breach_events`, `sla_breach_deliveries`, constraints, composite FKs, indexes, check constraints from Section 3). Prefer two revisions for isolated locking/retry; still one slice.
- New `backend/models/sla_breach.py` (`SlaBreachEvent`, `SlaBreachDelivery`, relationships, constraints/index metadata) + `backend/models/__init__.py` exports; optionally declare new unique constraints on model table args if metadata parity tests require.
- Tests (e.g. `backend/tests/v3/test_sla_breach_schema.py` or migration test file following `test_sla_policy_migration.py`): upgrade/downgrade on scratch DB; single Alembic head; D2 uniqueness `(organization_id, finding_id, due_at)` and delivery `(event_id, integration_id)`; D3 composite FKs reject cross-organization finding/integration pairings; cascade deletes findings→events→deliveries, integrations→deliveries, orgs→all; `sla_alerted_at`/existing tables unchanged; index existence/validity (`indisvalid` for CONCURRENTLY-built indexes); check constraints.
**Acceptance:** migrations apply cleanly and downgrade in order B then A; ORM metadata/migration tests pass; flags/default behavior untouched (no sweep/delivery code yet). **Rollback:** flags are still off; downgrade B then A (no data existed before rollout; destructive only if events later created).

### Slice 2 — Sweep and event creation (shipped with flags off)
**Files:**
- `backend/app/core/config.py`: add `sla_breach_sweep_enabled: bool = False`, `sla_breach_delivery_enabled: bool = False` (both default false; delivery may also be added in Slice 3 but define both here for flags contract).
- New `backend/services/findings/sla_breach_sweep.py` (sweep service: org rotation, batch SQL, event/delivery/in-app Alert insertion, marker stamp, constants, metrics/logs) and `backend/tasks/sla_breach_tasks.py` (sweep task wrapper using `SessionLocal` pattern, flag check) or add to `tasks/sla_tasks.py`; register include/module and `"sweep-sla-breach-events"` beat entry/`tasks.sla.*` route in `backend/workers/celery_app.py` (`:69-102`). Update D17 literal allowlist for the new sweep module/source literals in allowlist and guard tests.
- Metrics additions (`backend/metrics/prometheus.py`): sweep/event metrics from Section 8.1.
- Tests (e.g. `backend/tests/v3/test_sla_breach_sweep.py` + parity tests): disabled flag no writes/no queries; strict boundary parity with `is_breached()` (`due = now` skipped, `now-1µs` included, NULL excluded); scope excludes accepted_risk/dismissed/NULL due; baseline-marker rows skipped; per-org batch limit 200 and per-tick cap; rotating org order fairness; concurrent sweep workers using `_second_session`/two sessions produce one event per finding/due_at (unique conflict dedupe path logs and stamps marker) ; transaction rollback/crash between inserts leaves no partial event/delivery/marker; zero matching integrations still records event; recipient snapshot matches channel slack/discord + min_severity and does not change when integrations are added later; event unique dedupe with existing event stamps marker without duplicate deliveries; no HTTP invoked; in-app Alert (if adopted) created per event/no schema change; event creation marker equals batch `now` and single now per batch; lock_timeout behavior isolated.
**Acceptance:** with both flags off default no events/deliveries created; enabling only sweep produces events/deliveries pending and makes zero HTTP requests; all above tests pass; no delivery worker yet. **Rollback:** keep/return sweep flag false (or remove beat entry); no schema rollback required; any created events remain and can be inspected/purged by later retention or discarded with schema downgrade if pre-production.

### Slice 3 — Delivery worker, single-attempt adapter, retries, reaper, grouping
**Files:**
- `backend/services/alerts/sla_breach_adapters.py`: structured `DeliveryResult`, single-attempt HTTP helper (using `validate_webhook_url`/`fetch_url_validated` refactor), Slack/Discord individual and grouped payload builders, outcome mapping, Retry-After parsing/clamping, sanitized error codes.
- `backend/services/alerts/alerting_service.py` (minimal refactor only): factor/expose one-attempt post helper while preserving existing public sender signatures/default retry behavior (`send_slack_alert`, `send_discord_alert`, `_post_with_retry` verified 1b); no change to legacy dispatch semantics.
- New `backend/services/alerts/sla_breach_delivery.py` (claim/pre-check/suppression/grouping/completion/reaper/backoff/lease token) + delivery task in `backend/tasks/sla_breach_tasks.py`; register `"deliver-sla-breach-alerts"` beat entry/queue/expires in `workers/celery_app.py`; delivery metrics/gauges in `metrics/prometheus.py`; optionally update `alert_integrations.last_error/last_error_at` per Section 8.3 (if accepted).
- Tests (e.g. `test_sla_breach_delivery.py`, `test_sla_breach_adapters.py`, legacy sender tests): delivery flag off no claims/HTTP; adapter status mapping 2xx delivered, 5xx/408/429 retryable (429 bounded Retry-After both seconds/HTTP-date/invalid, clamped 0..3600), other 4xx/3xx/EgressBlocked/unreadable secret permanent/suppression, network exception retryable, sanitized errors never contain URL/token; legacy sender default behavior unchanged (existing tests); concurrent claim workers SKIP LOCKED no duplicate lease; completion conditional on lease token; late completion after reaper 0 rows logs; reaper requeues attempts<max and fails exhausted at max; backoff doubling/jitter/cap; request tx not open during HTTP (test with instrumented session or patched fetch); partial fan-out failure only affects failed delivery; ≤5 individual vs >5 one grouped message; grouped success all delivered and group failure retries all (exhausted boundary) with no per-event ledger deletion/merge; suppression reasons integration_unavailable/finding_not_actionable/superseded (including deleted integration cascade, inactive, unreadable secret, accepted_risk/dismissed/resolved, due_at mismatch); lease invariant constant test; crash-after-send duplicate window documented in test notes (simulate lease expiry/reap/resend); no Jira/EMAIL sends.
**Acceptance:** flags off no outbound HTTP; with sweep+delivery enabled seeded events deliver/suppress/retry correctly; grouped/flood behavior verified; no DB tx during HTTP; legacy alerting unchanged; all delivery tests pass. **Rollback:** set delivery flag false (stops new claims/HTTP; in-flight only finishes) or revert code; no schema changes; pending/delivering rows safe for later resume/reap.

### Slice 4 — Read-only API, UI section, docs, matrices, OpenAPI
**Files:**
- `backend/app/api/v1/alerting.py` (or a new `sla_breach_events.py` router included under `/v1`): three read-only routes from Section 7.1, Pydantic response schemas, org scoping via `principal.organization_id`, `require_permissions_dep(Permission.ALERT_MANAGE)`, derived status SQL/EXISTS and summary aggregation, no mutating routes.
- Tests: new `backend/tests/v3/test_sla_breach_events_api.py` (filters status/severity/since, pagination, summary counts/oldest pending, detail deliveries ordered, 404 unknown/foreign org identical, 401/403, forbidden keys/secret leak assertions, no POST/PATCH/DELETE accepted); update `backend/tests/v3/test_rbac_matrix.py` `EXPECTED` (`:113-123` pattern) and `backend/tests/v3/test_tenant_matrix.py` registries (`:42-115` pattern); `make openapi` regenerates `docs/openapi.json` and `docs/API.md`; drift tests `tests/v3/test_openapi_docs.py:31-48`.
- Frontend: `frontend/src/pages/Alerting.tsx` add read-only "SLA Breach Alerts" section (summary, filters, list, detail modal, failure/oldest-pending warning; no retry/cancel/replay; no webhook URL/secret); client functions/types in `frontend/src/lib/api.ts`, `frontend/src/lib/types.ts`, `frontend/src/lib/alerting.ts`; frontend tests near `frontend/src/lib/alerting.test.ts` for helpers.
- Docs: update `docs/SLA.md:253` statement and add API/UI/runbook references as needed (implementation slice only; this design doc untouched).
**Acceptance:** all three endpoints work org-scoped under ALERT_MANAGE; matrices pass; OpenAPI/API.md drift tests pass; UI displays events/deliveries without secrets and no mutation controls; 404/403 semantics tested. **Rollback:** revert code/docs/OpenAPI regeneration; no schema or data changes; endpoints are read-only so no data cleanup needed.

### Slice 5 — Retention, baseline/runbook tooling and operator docs
**Files:**
- `backend/tasks/retention_tasks.py`: add `SLA_BREACH_DELIVERED_RETENTION_DAYS = 90`, `SLA_BREACH_FAILED_RETENTION_DAYS = 180` constants and bounded purge logic (Section 9.1) integrated into `purge_expired_records()` counts/log/dry-run; no beat change needed (existing `purge-expired-rows` entry `workers/celery_app.py:97-101`).
- Tests: update `backend/tests/v3/test_retention.py` target set guard (`:340-359`) and add retention tests: age boundaries strict older than 90/180; delivered/suppressed/no_recipients purged at 90; failed purged at 180; mixed failed+delivered 180; pending/delivering never purged regardless of age; failed+pending not purged until pending resolves; dry-run no deletes; cascade deletes deliveries; cross-org isolation (old events in one org do not touch fresh events in another); bounded batch.
- New script `scripts/baseline_sla_breach_alerts.py`: default/`--dry-run` read-only check in exact sweep scope (status open/in_progress, due_date not null and `< now`, sla_alerted_at IS NULL; optional `--org-id`), `--apply` sets `sla_alerted_at = now()` in bounded tx idempotently, no events/deliveries/HTTP; add `scripts/baseline_sla_breach_alerts.py` exact occurrences to the D17 regex/literal allowlist for root `scripts/`; tests (e.g. `backend/tests/v3/test_baseline_sla_breach_alerts.py`) similar to backfill script tests (`tests/v3/test_backfill_sla_script.py` pattern): dry-run writes nothing, apply updates only sweep-scope rows, idempotent rerun, org filter, no events/deliveries created, HTTP absent.
- Operator docs/runbook: update `docs/SLA.md` or add operator runbook section with D16 steps, flags/restart requirement, rollback, migration invalid-index retry, baseline order; document downgrade data-loss warning.
**Acceptance:** retention tests and guard pass; pending/delivering never purged; baseline script read-only default and tested apply/idempotency; D16 runbook steps executable in staging; no changes to existing retention windows/tables. **Rollback:** revert code/docs/scripts commit; retention constants/logic removal has no schema effect; already-purged rows are gone by design (documented retention behavior).

---

## 11. Test matrix mapped to slices (all PROPOSED test additions)

Test patterns referenced are **VERIFIED** existing conventions: `_second_session` (`tests/v3/test_sla_recalc.py:652-653`), two `SessionLocal()` sessions (`tests/v3/test_dispatch_idempotency.py:234-244`), thread/barrier pattern from `tests/v3/test_findings_phase4b1.py:216-280` (from earlier discovery; use where threaded concurrency is needed), outbound HTTP mocked per existing alert tests.

| Scenario | Slice(s) | Expected assertion / test |
|---|---|---|
| **Duplicate beat ticks** | 2 (sweep), 3 (delivery) | Two sweep ticks same `now` claim disjoint/zero rows due marker+FOR UPDATE/unique; no duplicate events/deliveries; duplicate delivery tick sees claimed rows not pending and sends nothing extra. Beat entry has queue `celery` + `expires` 60. |
| **Concurrent workers** | 2, 3 | Two sessions/two tasks run sweep concurrently: `SKIP LOCKED` partitions findings, unique identity prevents duplicates; two delivery workers cannot both claim same row (`SKIP LOCKED` + status/lease); no duplicate completion; completion with stale lease token affects 0 rows. |
| **Crash between enqueue and delivery** | 3 | Event/delivery committed pending, worker dies before claim; next tick claims and delivers (at-least-once durable outbox); with delivery flag off nothing sent until enabled. |
| **Crash after send (duplicate window)** | 3 | Simulate HTTP success then no completion; lease expires after 5 min; reaper counts attempt/requeues (or fails when exhausted); next claim resends; assert documented duplicate possible, at-least-one delivery, no silent loss. |
| **Lease expiry and reaping** | 3 | Expired `delivering` rows: attempts<max → pending with backoff and cleared lease; attempts>=max → failed; reaper emits metrics/log; concurrent reaper SKIP LOCKED safe; future lease untouched. |
| **Poison messages** | 3 | Permanent outcomes (other 4xx, EgressBlocked, unreadable secret) go straight to failed/suppressed without endless retries; exhausting max_attempts (5) on retryable failures transitions failed; no stuck delivering/pending loop; group exhausted boundary tested. |
| **Integration disabled or deleted mid-flight** | 3, 4, 9 | Disabled/unreadable at pre-send re-check → suppressed `integration_unavailable` (no HTTP); deleted before claim → rows cascaded/no claim; deleted after claim/before completion → completion 0 rows logged, no crash; event remains with recomputed status; API never leaks secrets. |
| **Finding resolved or reopened mid-flight** | 2, 3, 4 | Resolved/dismissed before pre-send → suppressed `finding_not_actionable`; reopened changes due_date via existing reopen clear behavior (`services/findings/sla.py:496-532`) → old delivery suppressed `superseded`; reopened already-overdue deadline can yield new event with new due_at; unique dedupe if same due_at. |
| **Policy archived** | 2, 3 | Sweep/delivery use stored finding fields + event snapshots; archiving policy alone does not corrupt/delete events; if archive flow recalculation changes due_date, delivery re-check suppresses `superseded`; snapshot `policy_version_id`/`rule_key` remain readable (no FK to versions). |
| **Org deleted mid-flight** | 1, 3, 9 | Direct org delete cascades findings/events/deliveries/alerts; in-flight completion affects 0 rows and logs; no orphan/error; tenant tests extend existing org-cascade test (`test_sla_policy_migration.py:687-713`). |
| **Partial fan-out failure** | 2, 3 | Event with multiple integrations/deliveries: one integration permanent/retryable fails while another delivered; each delivery state/attempts/error independent; no event duplication; failures visible in summary/detail and metrics labels. |
| **Grouped-message failure** | 3 | >5 deliveries for one integration in tick → exactly one grouped HTTP call (payload count + top 10 by severity; no individual sends); success marks all delivered; failure charges all attempts and retries all together with shared next_attempt_at/error; exhausted rows fail while remaining retry (documented edge); per-event rows never merged/deleted; retry duplicates ledger intact. |
| **First-sweep flood after a backfill** | 2, 5 | Run backfill, read-only check, baseline `--apply`; enabling sweep creates 0 events for baselined overdue findings; unflagged newly overdue findings create events; per-tick cap bounds creation; delivery-off prevents any HTTP; grouping bounds >5 per integration. Negative test: without baseline first sweep would create N events up to cap (demonstrates reason for runbook step). |
| **Strict boundary** | 2 | Parametrized parity with `is_breached()` (`services/findings/sla.py:383-387`): due = now exactly not swept; now - 1µs swept; due=NULL excluded; single app-clock `now` per batch. |
| **Tenant isolation** | 1, 4 | Composite FKs reject cross-org finding/integration pairings; list/summary filter `organization_id == principal.organization_id`; foreign event_id returns identical 404 envelope; org B marker data never appears in org A counts/items; tenant matrix route coverage complete (`test_tenant_matrix.py:1-8, 20-115`). |
| **RBAC** | 4 | All three routes require `ALERT_MANAGE`; viewer/analyst 403, admin 200; API-key scope intersection predictions match `ROLE_PERMISSIONS`/`SCOPE_GRANTS` (`app/core/permissions.py:33-85`); update `test_rbac_matrix.py EXPECTED` (`:113-123` pattern). |
| **Matrices** | 4 | `test_rbac_matrix.py` required-permissions match + behavior; `test_tenant_matrix.py` route-table completeness + cross-org cases updated; no route omitted. |
| **Audit guard** | 0, 5 | `sla_alerted_at` literal scanner across `app/, services/, tasks/, scripts/` (explicit allowlist) and migrations separately; negative tests catch direct assignment, dict, `setattr`, raw SQL forms; allowlist updated deliberately for sweep module and baseline script; verified existing occurrences (1h) only allowed. (Existing retention inbound-FK guard updated in Slice 5.) |
| **OpenAPI drift** | 4 | `make openapi` regenerates `docs/openapi.json` + `docs/API.md`; `tests/v3/test_openapi_docs.py:31-48` passes; new routes documented; no drift. |
| **Atomic creation / zero recipients / dedupe** | 2 | Forced failure mid-batch rolls back event+deliveries+marker; zero matching integrations still records event; rescan/recalc/reopen/escalation contract cases from Section 4.2 covered; duplicate event insert logs dedupe and stamps marker. |
| **Adapter outcome mapping / sanitization** | 3 | 2xx delivered; 5xx/408/429 retryable; 429 Retry-After seconds/date/invalid/clamped; other 4xx/3xx/EgressBlocked/unreadable secret permanent/suppression; network exceptions retryable; `last_error`/logs contain no URL/token/raw exception; legacy send functions keep default behavior. |
| **Lease invariant / no tx during HTTP** | 3 | Constant assertion `5 * 10s + margin < 300s`; test verifies no DB transaction open during HTTP call (patched session/fetch hook). |
| **Retention boundaries** | 5 | Strict older-than boundaries; 90/180 day rules; pending/delivering never purged; failed at 180; cascade deliveries; dry-run; batch limit; guard targets updated. |
| **Baseline script** | 5 | `--dry-run` default read-only; `--apply` updates only exact sweep scope, idempotent, per-org filter, no events/deliveries/HTTP; script literal allowlisted. |

---

## 12. Risks and UNRESOLVED items (each with recommended answer)

| # | Risk / UNRESOLVED item | Recommended answer / status |
|---|---|---|
| 1 | **Per-tick caps values**: D18 fixes constants in code but leaves values open (`SWEEP_PER_TICK_FINDING_CAP`, `DELIVERY_PER_TICK_CAP`). Too low → slow backlog drain; too high → long ticks/load. | PROPOSED 2000 findings/tick and 5000 deliveries/tick (Section 2/5). Ship as code constants per D18, measure sweep duration/backlog and tune in follow-up. UNRESOLVED for sign-off. |
| 2 | **In-app Alert per event via JSON `message`** (1c): no finding FK/link, raw JSON string exposed by `GET /alerts`, not removed on direct finding delete. | PROPOSED adopt per-event Alert inserted in sweep tx using JSON message (Section 5.4) because no schema change is required; if maintainers dislike JSON-as-API shape, defer in-app Alerts without affecting outbox. UNRESOLVED. |
| 3 | **Sender refactor risk** (1b): single-attempt adapter cannot wrap existing `send_*` functions (internal retries/`bool`). Refactoring risks legacy alert behavior drift. | PROPOSED add a new one-attempt helper used only by breach adapter (or optional parameter with default preserving `_WEBHOOK_MAX_RETRIES=2`/bool) and leave public legacy functions untouched; golden tests lock legacy retry behavior. |
| 4 | **Strict per-integration-per-tick grouping under concurrency**: integration lock is released before HTTP; a new delivery created by a concurrent sweep after claim could form another message in the same wall-clock minute. | PROPOSED atomic claim bucket per integration + push leftover due rows to next tick (Section 5.3); residual race only with concurrent sweep+delivery on same integration in same minute. Accept for v1; if strict one-message-per-integration-per-60s is mandatory, add per-integration tick lease (Redis/DB column) as follow-up. UNRESOLVED strictness requirement. |
| 5 | **Duplicate sends after crash/timeout** (at-least-once): crash after HTTP success before completion or ambiguous timeout leaves lease → reaper → resend. | PROPOSED accept and document duplicate window; Slack/Discord webhooks have no idempotency key. No exactly-once claim. Test matrix covers it. |
| 6 | **In-flight state-change race**: finding resolved/reopened, integration disabled/deleted, org deleted after claim commit but during HTTP. | PROPOSED pre-send re-check in claim tx (suppress before send); after claim commit, an in-flight single request may still deliver (integration disabled/finding resolved) or completion updates 0 rows (deleted cascade) and logs; no retraction/retry on 0 rows. Documented; test matrix covers. |
| 7 | **Worker metrics not on API `/metrics`** (8.1): Prometheus default registry is per process; API `/metrics` (`main.py:98-104`) may not show worker counters/gauges without multiprocess/scrape config. `/health` stays static. | PROPOSED deployment must scrape worker metrics or enable prometheus_client multiprocess directory; external Prometheus alert for sweep/delivery failures; read-only summary API/UI gives in-app failure visibility. UNRESOLVED deployment topology (confirm with ops). |
| 8 | **Admin sweep-failure visibility without new table**: sweep global task failure not represented in org-scoped UI; static `/health`. | PROPOSED rely on metrics (`sweep_runs_total{outcome="error"}`, duration, Celery failure counter) + structured logs + external alert rule on missing `completed`/error rate; delivery failures visible via summary UI and existing integration `last_error` fields. Optional fallback minimal table heartbeat only if metrics alerting rejected (not proposed v1). UNRESOLVED sign-off on ops alerting. |
| 9 | **Sharing existing `alert_integrations.last_error` with legacy alerting** (8.3): outbox updating same columns as legacy `_record_delivery` could mix sources. | PROPOSED either accept (helpful Alerting page visibility, no schema change) or omit coupling and rely on summary UI; recommend accept if legacy path remains, with matching clear-on-success semantics and tests. UNRESOLVED sign-off. |
| 10 | **Guard scan roots omit `backend/models/`** (D17 wording) where literal occurrences exist (`models/finding.py:48,156`); scripts root includes new baseline script. | PROPOSED implement D17 roots exactly (`app/, services/, tasks/, scripts/`, migrations separately) and additionally include `backend/models/` in the scanner or explicit documented allowlist; recommend adding models root to prevent future model writes. UNRESOLVED minor scope decision. |
| 11 | **Group failure with mixed `attempts`**: grouped rows may have different attempt counts; D11 says group failure retries all. | PROPOSED all group rows get same error/http/next_attempt_at; rows reaching max_attempts become `failed`, remaining group rows return `pending` together; test covers exhausted boundary. If "retry all" must include already-exhausted rows, define exception to max_attempts (not recommended). UNRESOLVED edge wording. |
| 12 | **Retention semantics**: D15 names delivered/suppressed at 90 and failed at 180; zero-delivery (`no_recipients`) events unspecified; retention catches orphaning edges. | PROPOSED purge `no_recipients` at 90 days (terminal, no pending/delivering, bounded by NOT EXISTS failed/pending); failed+pending waits until no pending/devlivering then 180; pending/delivering never purged. Constants in code per D18 (can move to Settings later). UNRESOLVED sign-off for `no_recipients` and constant-vs-Settings. |
| 13 | **Retention query performance / race with worker**: NOT EXISTS over deliveries per event on large volume; worker completion after delete gets 0 rows. | PROPOSED bounded batch with `FOR UPDATE OF e SKIP LOCKED` + lock_timeout, cascade delete, EXPLAIN checklist 2.7 item 6; 0-row completion tolerated/logged (D3). If too slow later, add denormalized terminal state column (out of scope v1). UNRESOLVED until EXPLAIN. |
| 14 | **Lease vs DNS/validation latency**: HTTP timeout 10s verified (`alerting_service.py:33`); DNS resolution latency may be unbounded in stdlib calls; 5×10s+margin vs 300s lease. | PROPOSED constant assertion margin; measure p99 DNS/validation in implementation; reduce per-tick individual batch or increase lease if latency threatens 300s. UNRESOLVED measurement. |
| 15 | **Migration A CONCURRENTLY failure leaves INVALID index**; ADD CONSTRAINT brief lock; two migrations ordering. | PROPOSED two revisions; migration/runbook detect `indisvalid=false`, drop concurrently, retry; test on scratch DB; lock windows documented. UNRESOLVED lock-time measurement in production-like DB. |
| 16 | **EXPLAIN checklist all UNRESOLVED** (Section 2.7): sweep/claim/reaper/API/retention plans, whether sort appears, partial index usage, concurrency behavior. | PROPOSED run all checklist items on scratch DB in schema/sweep/delivery slices before enabling flags; adjust indexes only from measured plans. UNRESOLVED until run. |
| 17 | **API `status` semantics and `severity` filter typing**: derived status precedence has mixed-state edge (failed + delivered shows failed); findings severity is free `String` while AlertSeverity is enum. | PROPOSED precedence `no_recipients > failed > pending > delivered > suppressed` documented in Section 7.1; accept `severity` as exact string snapshot (max length validation, no enum rejection of legacy values). UNRESOLVED sign-off on filter enum/string choice. |
| 18 | **`since` naive datetime / API errors**: Pydantic may accept naive timestamps. | PROPOSED require timezone-aware ISO or normalize UTC explicitly with documented behavior; return 422 otherwise; test both. UNRESOLVED choice (recommend reject naive). |
| 19 | **Policy archived semantics**: archived policy may or may not trigger recalculation; sweep/delivery only read stored finding fields/event snapshot. | PROPOSED keep sweep/delivery based on stored columns/snapshots; if archive flow changes due_date, `superseded` handles; confirm intended product behavior in tests. UNRESOLVED product confirmation. |
| 20 | **Legacy immediate alerting vs new breach alerts differences**: legacy `process_finding_alerts` still alerts accepted-risk and has Jira/email; D12 excludes accepted-risk for breach sweep and D9 defers Jira/email. | PROPOSED leave legacy path unchanged (out of scope) and document differences in `docs/SLA.md`; new outbox only Slack/Discord, accepted-risk excluded. |
| 21 | **Deliveries for inactive integrations at event creation**: D10 says snapshot active integrations matching threshold; if integration goes inactive between event creation and delivery → suppressed `integration_unavailable`. | PROPOSED already designed; test covers. Question: should inactive integrations create delivery rows that immediately suppress? PROPOSED yes for audit clarity (snapshot at creation, suppress at delivery recheck). UNRESOLVED minor product choice. |
| 22 | **Baseline script choice**: tiny script vs `--baseline-overdue` option on `scripts/backfill_sla.py`. | PROPOSED dedicated `scripts/baseline_sla_breach_alerts.py` with read-only default + `--apply`, keep existing backfill script focused; add scanner allowlist in Slice 5. UNRESOLVED sign-off preference. |

---

## 13. Round summary and sign-off requests

**Written:** the single new file `docs/design/phase-4b6-sla-breach-alerting-design.md` (design only) with:
- Section 1: preconditions verified (main, HEAD `e294a57ed58238c59772d0433c14d2bb315664f6`, ahead/behind `0 1`, clean tree, Alembic head `d0e1f2a3b4c5`), verifications 1a–1h with exact `file:line`, and Decision Log D1–D18 with alternatives/rejections.
- Section 2: sweep algorithm, schedule/flags/constants, strict boundary parity with `is_breached()`, exact SQL and transaction shape, rotation/budget, partial index analysis, and EXPLAIN checklist marked UNRESOLVED.
- Section 3: proposed DDL tables/constraints/FKs/indexes, CONCURRENTLY prerequisite migration and downgrade, query mapping.
- Section 4: event creation transaction and full `sla_alerted_at` contract table (insert, rescan, reopen, escalation, recalculation/backfill baselining, accepted_risk, severity downgrade, extended deadline, dismissal, NULL due, deletions).
- Section 5: delivery worker claim/pre-send re-check/grouping (≤5 individual vs one group with count + top 10, group marked/retried together), structured single-attempt adapter/outcome mapping/429 Retry-After/backoff, reaper, suppression table, completion 0-row tolerance, lease invariant, duplicate window, optional in-app Alert via existing `Alert` JSON message.
- Section 6: flags, ordered D16 rollout runbook, baseline script design, first-sweep-flood guard, rollback by flags.
- Section 7: read-only API endpoints/schemas/filters/derived status, errors, no audit for reads, `ALERT_MANAGE` RBAC and tenant matrix registration, OpenAPI regeneration, existing Alerting page UI section, no webhook URL/secret exposure.
- Section 8: low-cardinality metrics/logs, `/health` static, admin failure-detection mechanism with caveats.
- Section 9: 90/180-day retention proposal and org/asset/finding/integration deletion cascade behavior.
- Section 10: six ordered slices (0 hardening; 1 schema/models/migration; 2 sweep/event creation; 3 delivery worker/adapter/reaper; 4 API/UI/docs/OpenAPI; 5 retention/baseline/runbook) each with files, tests, acceptance, rollback.
- Section 11: test matrix mapped to slices covering all required scenarios.
- Section 12: risks and UNRESOLVED items each with recommended answer.

**Decisions needing maintainer sign-off first:** D1–D18 (especially D3 composite FKs/CONCURRENTLY migration, D5/D7 lease+cap values, D8 sender refactor, D9 Jira/email deferral, D10/D11 grouping and optional in-app JSON Alert, D13 ALERT_MANAGE read-only API/UI, D14 admin visibility without new table, D15 retention constants/no_recipients handling, D16 baseline script order, D17 Slice 0 semantics/guard roots). **Key UNRESOLVED items needing answers:** per-tick cap values (#1), in-app Alert JSON adoption (#2), strict per-integration-per-tick grouping concurrency (#4), worker metrics scrape topology and sweep-failure alerting (#7/#8), integration `last_error` sharing (#9), guard roots including models (#10), no_recipients retention (#12), API status/severity/since typing (#17/#18), baseline script choice (#22), and all EXPLAIN measurements (#16).

**STOP — no implementation performed.**

---

## Maintainer sign-off

- D1-D18 approved as written, with these answers to the open items.
- Per-tick caps: per-org batch 200; at most 5 batches per org per tick; at most 2,000 events per tick; 45 s wall-clock budget; the starting org rotates each tick; leftovers stay eligible for the next tick.
- In-app Alert for breaches: deferred (no finding link; the Alerting page section covers visibility).
- Grouping under concurrency: best-effort. A worker claims up to 50 pending deliveries for ONE integration per claim, sends up to 5 individually or one group beyond that, and groups only what it claimed. Two workers may each send a group to the same integration in one tick; accepted. No per-integration locks.
- Failure visibility without a new table: the sweep writes a heartbeat key to Redis at the end of each successful tick (TTL 10 minutes, with counts). The summary endpoint returns `sweep_last_ok_at` and `sweep_stale` (true when the sweep flag is on and the age exceeds 3 cadences). Pending count, oldest-pending age and failed count come from the DB at request time. /metrics gauges are computed from the DB at scrape time with a 30 s cache; counters and histograms follow whatever pattern metrics/celery_metrics.py uses, and if workers are not scraped they stay log-only. Alerting about alerting must not use the same integrations.
- Breach delivery failures are NOT written to alert_integrations.last_error (it is shared with finding dispatch and drives its in-app Alert streak). They live only in the deliveries table.
- The guard scan roots include backend/models/ (models/finding.py allowlisted as a declaration).
- Events with zero recipients (no_recipients) follow the 90-day delivered retention window.
- EXPLAIN gate (in the sweep slice, on a scratch DB with about 1M findings across about 100 orgs): the sweep query must use the partial index, with at most an incremental sort on id, and run under 50 ms per 200-row batch. If it misses, propose an index change in that slice; no change now.
- API filters: `status` and `severity` are Literal types (422 otherwise); `since` is a timezone-aware ISO-8601 datetime normalized to UTC (naive gives 422); keyset pagination on (created_at, id), limit at most 200.
- Baseline script: scripts/baseline_sla_breach_alerts.py beside backfill_sla.py; dry-run by default, `--apply` required to write, `--org-id`, batched; it is an allowlisted sla_alerted_at writer.
- Anything not listed: adopt the design doc's own recommendation.

