import { describe, expect, it } from 'vitest'

import {
  FINDING_STATUS_OPTIONS,
  findingStatusBadgeClass,
  findingStatusLabel,
  scanStatusBadgeClass,
  verificationBadgeClass,
} from './statusBadges'

describe('scanStatusBadgeClass', () => {
  it.each([
    ['completed', 'text-success-600 bg-success-100'],
    ['running', 'text-primary-600 bg-primary-100'],
    ['pending', 'text-warning-600 bg-warning-100'],
    ['failed', 'text-danger-600 bg-danger-100'],
    // Phase 1 gated-but-not-run scans render distinctly from failures.
    ['skipped', 'text-amber-700 bg-amber-100'],
    ['retrying', 'text-gray-600 bg-gray-100'],
    ['bogus', 'text-gray-600 bg-gray-100'],
  ])('maps %s to %s', (status, expected) => {
    expect(scanStatusBadgeClass(status)).toBe(expected)
  })
})

describe('verificationBadgeClass', () => {
  it.each([
    ['verified', 'text-success-600 bg-success-100'],
    ['pending', 'text-warning-600 bg-warning-100'],
    // Grandfathered grace rows must never look verified.
    ['grandfathered', 'text-amber-700 bg-amber-100'],
    ['failed', 'text-danger-600 bg-danger-100'],
    ['expired', 'text-gray-600 bg-gray-100'],
    ['bogus', 'text-gray-600 bg-gray-100'],
  ])('maps %s to %s', (status, expected) => {
    expect(verificationBadgeClass(status)).toBe(expected)
  })

  it('never styles grandfathered as verified', () => {
    expect(verificationBadgeClass('grandfathered')).not.toBe(verificationBadgeClass('verified'))
  })
})

describe('finding status badges (Phase 4b.4)', () => {
  it.each([
    ['open', 'Open', 'text-danger-700 bg-danger-100'],
    ['in_progress', 'In Progress', 'text-warning-700 bg-warning-100'],
    ['accepted_risk', 'Accepted Risk', 'text-amber-700 bg-amber-100'],
    ['resolved', 'Resolved', 'text-success-700 bg-success-100'],
    ['false_positive', 'False Positive', 'text-gray-600 bg-gray-100'],
  ])('maps %s to %s with %s', (status, label, classes) => {
    expect(findingStatusLabel(status)).toBe(label)
    expect(findingStatusBadgeClass(status)).toBe(classes)
  })

  it('keeps accepted risk visually distinct from false positive', () => {
    expect(findingStatusBadgeClass('accepted_risk')).not.toBe(
      findingStatusBadgeClass('false_positive'),
    )
  })

  it('lists all five statuses in filter order', () => {
    expect(FINDING_STATUS_OPTIONS.map((option) => option.value)).toEqual([
      'open',
      'in_progress',
      'accepted_risk',
      'resolved',
      'false_positive',
    ])
  })
})
