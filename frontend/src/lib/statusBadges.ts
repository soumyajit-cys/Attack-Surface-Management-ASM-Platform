/**
 * Badge classes for scan and verification statuses.
 *
 * Pure helpers (no DOM) so they are unit-tested in statusBadges.test.ts.
 * Unknown statuses intentionally fall back to neutral gray.
 */

export function scanStatusBadgeClass(status: string): string {
  switch (status) {
    case 'completed':
      return 'text-success-600 bg-success-100'
    case 'running':
      return 'text-primary-600 bg-primary-100'
    case 'pending':
      return 'text-warning-600 bg-warning-100'
    case 'failed':
      return 'text-danger-600 bg-danger-100'
    case 'skipped':
      // Phase 1: scans gated by domain verification (unverified/expired).
      return 'text-amber-700 bg-amber-100'
    default:
      return 'text-gray-600 bg-gray-100'
  }
}

export function verificationBadgeClass(status: string): string {
  switch (status) {
    case 'verified':
      return 'text-success-600 bg-success-100'
    case 'pending':
      return 'text-warning-600 bg-warning-100'
    case 'grandfathered':
      // Grace-period row: scans run, but the owner must verify. Amber, and
      // the Scans page additionally shows the grace deadline. Never styled
      // as verified.
      return 'text-amber-700 bg-amber-100'
    case 'failed':
      return 'text-danger-600 bg-danger-100'
    default:
      // expired and anything unexpected render neutral.
      return 'text-gray-600 bg-gray-100'
  }
}

/**
 * Finding workflow status badge classes (Phase 4b.4).
 *
 * ``accepted_risk`` is deliberately amber (real, deferred exposure) while
 * ``false_positive`` is neutral gray: the two dismissed states must never
 * look interchangeable.
 */
export function findingStatusBadgeClass(status: string): string {
  switch (status) {
    case 'open':
      return 'text-danger-700 bg-danger-100'
    case 'in_progress':
      return 'text-warning-700 bg-warning-100'
    case 'accepted_risk':
      return 'text-amber-700 bg-amber-100'
    case 'resolved':
      return 'text-success-700 bg-success-100'
    case 'false_positive':
      return 'text-gray-600 bg-gray-100'
    default:
      return 'text-gray-600 bg-gray-100'
  }
}

export function findingStatusLabel(status: string): string {
  switch (status) {
    case 'open':
      return 'Open'
    case 'in_progress':
      return 'In Progress'
    case 'accepted_risk':
      return 'Accepted Risk'
    case 'resolved':
      return 'Resolved'
    case 'false_positive':
      return 'False Positive'
    default:
      return status
  }
}

/** Ordered options for filters and summaries (all five statuses). */
export const FINDING_STATUS_OPTIONS: ReadonlyArray<{
  value: string
  label: string
}> = [
  { value: 'open', label: 'Open' },
  { value: 'in_progress', label: 'In Progress' },
  { value: 'accepted_risk', label: 'Accepted Risk' },
  { value: 'resolved', label: 'Resolved' },
  { value: 'false_positive', label: 'False Positive' },
]
