import { dueDateAbsolute, dueDateRelative, slaStateBadgeClass, slaStateLabel } from '../lib/sla'

interface SlaStateBadgeProps {
  state?: string | null
  dueDate?: string | null
}

/**
 * Read-only SLA badge used in the findings list and on the finding detail.
 *
 * The tooltip always carries the raw UTC ISO deadline so operators can copy
 * the exact value; the visible text stays human-friendly.
 */
export function SlaStateBadge({ state, dueDate }: SlaStateBadgeProps) {
  const label = slaStateLabel(state)
  const showAbsolute = Boolean(dueDate) && state !== 'not_evaluated' && state !== 'no_sla'
  const showRelative = state === 'overdue' || state === 'due_soon' || state === 'on_track'

  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <span className={`badge ${slaStateBadgeClass(state)}`}>{label}</span>
      {showAbsolute && dueDate && (
        <span className="text-xs text-gray-500" title={dueDate}>
          {showRelative ? `${dueDateRelative(dueDate)} · ` : ''}
          {dueDateAbsolute(dueDate)}
        </span>
      )}
    </span>
  )
}
