import { describe, expect, it } from 'vitest'

import {
  SLA_CATEGORIES,
  SLA_SEVERITIES,
  canManageSla,
  conditionSummary,
  describeAnchorSource,
  describeResolutionSource,
  dueDateRelative,
  hasEmptyConditions,
  shadowsRulesBelow,
  slaChangeLines,
  slaStateBadgeClass,
  slaStateLabel,
} from './sla'
import type { SlaRule } from './types'

const STATES = ['not_evaluated', 'no_sla', 'inactive', 'overdue', 'due_soon', 'on_track']

describe('SLA constants', () => {
  it('exposes the shared severities and categories', () => {
    expect([...SLA_SEVERITIES]).toEqual(['critical', 'high', 'medium', 'low', 'info'])
    expect(SLA_CATEGORIES).toContain('tls')
    expect(SLA_CATEGORIES).toContain('general')
  })
})

describe('SLA state presentation', () => {
  it('maps every state to a label', () => {
    expect(STATES.map((state) => slaStateLabel(state))).toEqual([
      'Not evaluated',
      'No SLA',
      'Inactive',
      'Overdue',
      'Due soon',
      'On track',
    ])
  })

  it('maps every state to a badge class', () => {
    expect(slaStateBadgeClass('not_evaluated')).toBe('text-gray-600 bg-gray-100')
    expect(slaStateBadgeClass('no_sla')).toBe('text-gray-600 bg-gray-100')
    expect(slaStateBadgeClass('inactive')).toBe('text-gray-500 bg-gray-100')
    expect(slaStateBadgeClass('overdue')).toBe('text-danger-700 bg-danger-100')
    expect(slaStateBadgeClass('due_soon')).toBe('text-amber-700 bg-amber-100')
    expect(slaStateBadgeClass('on_track')).toBe('text-success-700 bg-success-100')
  })

  it('falls back safely for unknown or missing states', () => {
    expect(slaStateLabel(undefined)).toBe('Not evaluated')
    expect(slaStateLabel('mystery')).toBe('Mystery')
    expect(slaStateBadgeClass('mystery')).toBe('text-gray-600 bg-gray-100')
  })
})

describe('condition summaries', () => {
  it('describes an empty condition document as matching everything', () => {
    expect(conditionSummary({ schema_version: 1, conditions: [] })).toBe('Matches everything')
    expect(conditionSummary(null)).toBe('Matches everything')
  })

  it('describes eq and in clauses', () => {
    expect(
      conditionSummary({
        schema_version: 1,
        conditions: [{ field: 'severity', op: 'eq', value: 'high' }],
      }),
    ).toBe('Severity is High')

    expect(
      conditionSummary({
        schema_version: 1,
        conditions: [
          { field: 'severity', op: 'in', value: ['high', 'critical'] },
          { field: 'category', op: 'in', value: ['tls'] },
        ],
      }),
    ).toBe('Severity in High, Critical and Category in Tls')
  })
})

describe('rule shadowing', () => {
  const base: SlaRule = {
    id: 1,
    rule_key: 'k1',
    priority: 10,
    is_enabled: true,
    duration_days: 7,
    conditions: { schema_version: 1, conditions: [] },
  }
  const below: SlaRule = {
    id: 2,
    rule_key: 'k2',
    priority: 20,
    is_enabled: true,
    duration_days: 14,
    conditions: {
      schema_version: 1,
      conditions: [{ field: 'severity', op: 'eq', value: 'low' }],
    },
  }

  it('detects empty conditions', () => {
    expect(hasEmptyConditions(base.conditions)).toBe(true)
    expect(hasEmptyConditions(below.conditions)).toBe(false)
  })

  it('warns only when an enabled empty rule shadows a lower enabled rule', () => {
    expect(shadowsRulesBelow(base, [base, below])).toBe(true)
    expect(shadowsRulesBelow(below, [base, below])).toBe(false)
    expect(shadowsRulesBelow(base, [base])).toBe(false)
    expect(shadowsRulesBelow({ ...base, is_enabled: false }, [base, below])).toBe(false)
  })
})

describe('due date helpers', () => {
  it('renders relative future and past deadlines', () => {
    const now = new Date('2026-01-10T12:00:00Z')
    expect(dueDateRelative('2026-01-12T12:00:00Z', now)).toBe('in 2 days')
    expect(dueDateRelative('2026-01-10T09:00:00Z', now)).toBe('3 hours overdue')
    expect(dueDateRelative(null, now)).toBe('—')
  })
})

describe('source descriptions', () => {
  it('explains anchors and resolution sources in plain language', () => {
    expect(describeAnchorSource('first_seen_at')).toContain('first seen')
    expect(describeAnchorSource('severity_change')).toContain('severity changed')
    expect(describeAnchorSource(null)).toBe('the evaluation started')
    expect(describeResolutionSource('asset_assignment')).toContain('assigned directly')
    expect(describeResolutionSource('org_default')).toContain('default policy')
    expect(describeResolutionSource('fallback_constants')).toContain('built-in')
    expect(describeResolutionSource(null)).toBe('the stored policy snapshot')
  })
})

describe('sla_change rendering', () => {
  it('formats a valid JSON comment', () => {
    const lines = slaChangeLines(
      JSON.stringify({
        reason: 'reopen',
        old_due_date: null,
        new_due_date: '2026-12-20T00:00:00Z',
        old_sla_policy_version_id: 2,
        new_sla_policy_version_id: 3,
      }),
    )
    expect(lines[0]).toBe('Reason: Reopen.')
    expect(lines.join(' ')).toContain('Policy version: #2 → #3')
  })

  it('falls back to raw text when the comment is not valid JSON', () => {
    expect(slaChangeLines('hand-edited note')).toEqual(['hand-edited note'])
  })

  it('falls back to a generic line for an empty comment', () => {
    expect(slaChangeLines(null)).toEqual(['SLA clock updated.'])
  })
})

describe('role gating', () => {
  it('requires org:manage to mutate SLA configuration', () => {
    expect(canManageSla({ permissions: ['org:manage'] })).toBe(true)
    expect(canManageSla({ permissions: ['finding:read'] })).toBe(false)
    expect(canManageSla(null)).toBe(false)
  })
})
