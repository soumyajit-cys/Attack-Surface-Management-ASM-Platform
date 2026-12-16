/**
 * Shared SLA constants and presentation helpers (Phase 4b.5, Slice 7).
 *
 * The constant arrays MUST mirror ``backend/services/findings/sla_config.py``
 * (``SLA_SEVERITIES`` / ``SLA_CATEGORIES``). A backend test parses this file
 * and fails with a pointer to both files when they drift.
 *
 * Everything here is pure (no React, no DOM) so it is unit-tested directly.
 */

import type { SlaConditionDocument, SlaRule, SlaState } from './types'

export const SLA_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const

export const SLA_CATEGORIES = [
  'network_exposure',
  'tls',
  'security_headers',
  'vulnerability',
  'email_security',
  'subdomain_takeover',
  'general',
] as const

/** Must match ``SLA_DUE_SOON_HOURS`` in the backend. */
export const SLA_DUE_SOON_HOURS = 48

export type SlaSeverity = (typeof SLA_SEVERITIES)[number]
export type SlaCategory = (typeof SLA_CATEGORIES)[number]

export function humanizeSlaValue(value: string): string {
  return value.replace(/_/g, ' ').replace(/\b\w/g, (character) => character.toUpperCase())
}

const STATE_LABELS: Record<SlaState, string> = {
  not_evaluated: 'Not evaluated',
  no_sla: 'No SLA',
  inactive: 'Inactive',
  overdue: 'Overdue',
  due_soon: 'Due soon',
  on_track: 'On track',
}

const STATE_BADGES: Record<SlaState, string> = {
  not_evaluated: 'text-gray-600 bg-gray-100',
  no_sla: 'text-gray-600 bg-gray-100',
  inactive: 'text-gray-500 bg-gray-100',
  overdue: 'text-danger-700 bg-danger-100',
  due_soon: 'text-amber-700 bg-amber-100',
  on_track: 'text-success-700 bg-success-100',
}

export function slaStateLabel(state: SlaState | string | null | undefined): string {
  if (!state) return 'Not evaluated'
  return STATE_LABELS[state as SlaState] ?? humanizeSlaValue(String(state))
}

export function slaStateBadgeClass(state: SlaState | string | null | undefined): string {
  if (!state) return STATE_BADGES.not_evaluated
  return STATE_BADGES[state as SlaState] ?? STATE_BADGES.not_evaluated
}

/** True when a rule has no conditions (it matches every finding). */
export function hasEmptyConditions(conditions: SlaConditionDocument | null | undefined): boolean {
  return !conditions?.conditions?.length
}

/**
 * A rule with empty conditions matches everything and therefore hides every
 * enabled rule with a higher priority number (i.e. below it in the table).
 */
export function shadowsRulesBelow(rule: SlaRule, rules: ReadonlyArray<SlaRule>): boolean {
  if (!rule.is_enabled || !hasEmptyConditions(rule.conditions)) return false
  return rules.some(
    (other) => other.id !== rule.id && other.is_enabled && other.priority > rule.priority,
  )
}

function conditionClause(condition: { field: string; op: string; value: unknown }): string {
  const field = humanizeSlaValue(condition.field)
  if (condition.op === 'eq') {
    return `${field} is ${humanizeSlaValue(String(condition.value))}`
  }
  if (condition.op === 'in') {
    const values = Array.isArray(condition.value) ? condition.value : []
    return `${field} in ${values.map((value) => humanizeSlaValue(String(value))).join(', ')}`
  }
  return `${field} ${condition.op} ${String(condition.value)}`
}

/** Human-readable summary of a rule's condition document. */
export function conditionSummary(conditions: SlaConditionDocument | null | undefined): string {
  const clauses = conditions?.conditions ?? []
  if (!clauses.length) return 'Matches everything'
  return clauses.map(conditionClause).join(' and ')
}

/** Only org admins may mutate SLA policies/assignments. */
export function canManageSla(user: { permissions?: string[] } | null | undefined): boolean {
  return user?.permissions?.includes('org:manage') ?? false
}

function toDate(value: string | null | undefined): Date | null {
  if (!value) return null
  const parsed = new Date(value)
  return Number.isNaN(parsed.getTime()) ? null : parsed
}

/** Absolute local rendering of a deadline (tooltip content). */
export function dueDateAbsolute(value: string | null | undefined): string {
  const date = toDate(value)
  return date ? date.toLocaleString() : '—'
}

/** Short relative rendering, e.g. "in 2 days", "3 hours overdue". */
export function dueDateRelative(value: string | null | undefined, now: Date = new Date()): string {
  const date = toDate(value)
  if (!date) return '—'
  const deltaMs = date.getTime() - now.getTime()
  const future = deltaMs >= 0
  const minutes = Math.round(Math.abs(deltaMs) / 60000)
  let amount: string
  if (minutes < 60) {
    amount = `${minutes} minute${minutes === 1 ? '' : 's'}`
  } else if (minutes < 60 * 24) {
    const hours = Math.round(minutes / 60)
    amount = `${hours} hour${hours === 1 ? '' : 's'}`
  } else {
    const days = Math.round(minutes / (60 * 24))
    amount = `${days} day${days === 1 ? '' : 's'}`
  }
  return future ? `in ${amount}` : `${amount} overdue`
}

/** Plain-language explanation for a stored anchor source. */
export function describeAnchorSource(source: string | null | undefined): string {
  switch (source) {
    case 'first_seen_at':
      return 'the finding was first seen'
    case 'created_at':
      return 'the finding was created'
    case 'evaluated_at':
      return 'the deadline was evaluated'
    case 'reopen':
      return 'the finding was reopened'
    case 'severity_change':
      return 'the severity changed'
    default:
      return 'the evaluation started'
  }
}

/** Plain-language explanation for a stored resolution source. */
export function describeResolutionSource(source: string | null | undefined): string {
  switch (source) {
    case 'asset_assignment':
      return 'a policy assigned directly to this asset'
    case 'org_default':
      return "the organization's default policy"
    case 'fallback_constants':
      return 'the built-in default durations (no usable policy)'
    default:
      return 'the stored policy snapshot'
  }
}

/**
 * Defensive rendering of an ``sla_change`` event comment.
 *
 * The comment is a JSON object written by the backend, but historical or
 * hand-edited rows may not be valid JSON, so invalid input falls back to the
 * raw text rather than throwing.
 */
export function slaChangeLines(comment: string | null | undefined): string[] {
  const raw = (comment ?? '').trim()
  if (!raw) return ['SLA clock updated.']

  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return [raw]
  }
  if (!parsed || typeof parsed !== 'object') {
    return [raw]
  }

  const record = parsed as Record<string, unknown>
  const lines: string[] = []
  const reason = typeof record.reason === 'string' ? record.reason : null
  if (reason) lines.push(`Reason: ${humanizeSlaValue(reason)}.`)

  const oldDue = typeof record.old_due_date === 'string' ? record.old_due_date : null
  const newDue = typeof record.new_due_date === 'string' ? record.new_due_date : null
  if (oldDue || newDue) {
    lines.push(
      `Deadline: ${oldDue ? dueDateAbsolute(oldDue) : '—'} → ${newDue ? dueDateAbsolute(newDue) : '—'}.`,
    )
  }

  const oldVersion = record.old_sla_policy_version_id
  const newVersion = record.new_sla_policy_version_id
  if (typeof oldVersion === 'number' || typeof newVersion === 'number') {
    lines.push(
      `Policy version: ${typeof oldVersion === 'number' ? `#${oldVersion}` : '—'} → ${
        typeof newVersion === 'number' ? `#${newVersion}` : '—'
      }.`,
    )
  }

  return lines.length ? lines : ['SLA clock updated.']
}
