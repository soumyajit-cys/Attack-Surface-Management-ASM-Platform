import { useEffect, useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { useToast } from '../components/ui/Toaster'
import { api, getApiErrorMessage } from '../lib/api'
import type { Finding, FindingTimelineEvent } from '../lib/types'
import { SEVERITY_COLORS } from '../lib/types'
import { findingStatusBadgeClass, findingStatusLabel } from '../lib/statusBadges'
import {
  describeAnchorSource,
  describeResolutionSource,
  dueDateAbsolute,
  slaChangeLines,
} from '../lib/sla'
import { SlaStateBadge } from '../components/SlaStateBadge'
import { ArrowLeft } from 'lucide-react'

export function FindingDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const { addToast } = useToast()
  const [finding, setFinding] = useState<Finding | null>(null)
  const [timeline, setTimeline] = useState<FindingTimelineEvent[]>([])
  const [loading, setLoading] = useState(true)

  const fetchFinding = async () => {
    if (!id) return
    setLoading(true)
    try {
      const data = await api.getFinding(Number(id))
      setFinding(data)
    } catch (error) {
      addToast({
        type: 'error',
        title: 'Failed to load finding',
        message: getApiErrorMessage(error),
      })
    } finally {
      setLoading(false)
    }
  }

  const fetchTimeline = async () => {
    if (!id) return
    try {
      const data = await api.getFindingTimeline(Number(id))
      setTimeline(data.items)
    } catch {
      // The timeline is supplementary; a failure must not block the finding.
      setTimeline([])
    }
  }

  useEffect(() => {
    fetchFinding()
    fetchTimeline()
  }, [id])

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-12 w-12 border-4 border-primary-600 border-t-transparent" />
      </div>
    )
  }
  if (!finding) {
    return (
      <div className="text-center py-12">
        <h2 className="text-xl font-semibold text-gray-900">Finding not found</h2>
        <button onClick={() => navigate('/findings')} className="btn-primary mt-4">
          Back to Findings
        </button>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <button
            onClick={() => navigate('/findings')}
            className="p-2 rounded-lg hover:bg-gray-100"
            aria-label="Back to findings"
          >
            <ArrowLeft className="w-5 h-5" />
          </button>
          <div>
            <h1 className="text-2xl font-bold text-gray-900">{finding.title}</h1>
            <div className="flex items-center gap-2 mt-1">
              <span className={`badge ${SEVERITY_COLORS[finding.severity] || 'badge-info'}`}>
                {finding.severity.toUpperCase()}
              </span>
              <span className={`badge ${findingStatusBadgeClass(finding.status ?? 'open')}`}>
                {findingStatusLabel(finding.status ?? 'open')}
              </span>
              <span className="text-sm text-gray-500 capitalize">
                {finding.category.replace('_', ' ')}
              </span>
            </div>
            <p className="text-gray-500 mt-1">
              Created {new Date(finding.created_at).toLocaleString()}
            </p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          <div className="card p-6">
            <h2 className="text-lg font-semibold text-gray-900 mb-4">Description</h2>
            <p className="text-gray-600 whitespace-pre-wrap">{finding.description}</p>
          </div>

          {(finding.cve_ids?.length || finding.cvss_score != null) && (
            <div className="card p-6">
              <h2 className="text-lg font-semibold text-gray-900 mb-4">CVE Enrichment</h2>
              {finding.cvss_score != null && (
                <p className="text-sm text-gray-600 mb-3">
                  CVSS base score:{' '}
                  <span className="font-semibold text-gray-900">
                    {finding.cvss_score.toFixed(1)}
                  </span>
                </p>
              )}
              <div className="flex flex-wrap gap-2">
                {(finding.cve_ids ?? []).map((cve) => (
                  <a
                    key={cve}
                    href={`https://osv.dev/vulnerability/${cve}`}
                    target="_blank"
                    rel="noreferrer"
                    className="badge badge-high hover:underline"
                  >
                    {cve}
                  </a>
                ))}
              </div>
            </div>
          )}

          <div className="card p-6">
            <h2 className="text-lg font-semibold text-gray-900 mb-4">Recommendation</h2>
            <div className="bg-gray-50 p-4 rounded-lg">
              <p className="text-gray-700">{finding.recommendation}</p>
            </div>
          </div>

          {timeline.length > 0 && (
            <div className="card p-6">
              <h2 className="text-lg font-semibold text-gray-900 mb-4">Activity</h2>
              <ol className="space-y-4">
                {timeline.map((event) => (
                  <li key={event.id} className="text-sm">
                    <p className="font-medium text-gray-900 capitalize">
                      {event.event_type.replace(/_/g, ' ')}
                    </p>
                    <p className="text-xs text-gray-500">
                      {new Date(event.created_at).toLocaleString()}
                    </p>
                    {event.event_type === 'sla_change' ? (
                      <ul className="mt-1 text-gray-700 space-y-0.5">
                        {slaChangeLines(event.comment).map((line, index) => (
                          <li key={index}>{line}</li>
                        ))}
                      </ul>
                    ) : event.comment ? (
                      <p className="mt-1 text-gray-700 whitespace-pre-wrap">{event.comment}</p>
                    ) : event.old_value || event.new_value ? (
                      <p className="mt-1 text-gray-700">
                        {event.old_value ?? '—'} → {event.new_value ?? '—'}
                      </p>
                    ) : null}
                  </li>
                ))}
              </ol>
            </div>
          )}
        </div>

        <div className="space-y-6">
          <div className="card p-6">
            <h2 className="text-lg font-semibold text-gray-900 mb-4">SLA</h2>
            <SlaStateBadge state={finding.sla_state} dueDate={finding.due_date} />
            <div className="mt-4 text-sm text-gray-600">
              {finding.sla ? (
                finding.sla.matched ? (
                  <dl className="space-y-2">
                    <div className="flex justify-between gap-4">
                      <dt className="text-gray-500">Policy</dt>
                      <dd className="text-gray-900 text-right">
                        {finding.sla.policy_name ?? 'Unknown'}
                        {finding.sla.policy_version_number != null
                          ? ` v${finding.sla.policy_version_number}`
                          : ''}
                      </dd>
                    </div>
                    {finding.sla.rule_priority != null && (
                      <div className="flex justify-between gap-4">
                        <dt className="text-gray-500">Rule priority</dt>
                        <dd className="text-gray-900 text-right">{finding.sla.rule_priority}</dd>
                      </div>
                    )}
                    {finding.sla.duration_days != null && (
                      <div className="flex justify-between gap-4">
                        <dt className="text-gray-500">Duration</dt>
                        <dd className="text-gray-900 text-right">
                          {finding.sla.duration_days} day
                          {finding.sla.duration_days === 1 ? '' : 's'}
                        </dd>
                      </div>
                    )}
                    {finding.sla.anchor && (
                      <div>
                        <dt className="text-gray-500">Clock starts</dt>
                        <dd className="text-gray-900">
                          {dueDateAbsolute(finding.sla.anchor)} —{' '}
                          {describeAnchorSource(finding.sla.anchor_source)}
                        </dd>
                      </div>
                    )}
                    <div>
                      <dt className="text-gray-500">Policy source</dt>
                      <dd className="text-gray-900">
                        {describeResolutionSource(finding.sla.resolution_source)}
                      </dd>
                    </div>
                    {finding.sla.due_at && (
                      <div className="flex justify-between gap-4">
                        <dt className="text-gray-500">Due</dt>
                        <dd className="text-gray-900 text-right" title={finding.sla.due_at}>
                          {dueDateAbsolute(finding.sla.due_at)}
                        </dd>
                      </div>
                    )}
                  </dl>
                ) : (
                  <p>
                    No rule in the effective policy matched this finding, so no deadline is set.
                  </p>
                )
              ) : finding.sla_state === 'not_evaluated' ? (
                <p>
                  This finding has not been evaluated against an SLA policy yet. Its deadline will
                  be set at the next evaluation.
                </p>
              ) : (
                <p>No SLA snapshot is stored for this finding.</p>
              )}
            </div>
          </div>

          <div className="card p-6">
            <h2 className="text-lg font-semibold text-gray-900 mb-4">Details</h2>
            <dl className="space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <dt className="text-sm text-gray-500">Asset</dt>
                  <dd className="font-medium text-gray-900">
                    {finding.asset_name && (
                      <button
                        onClick={() => navigate(`/assets/${finding.asset_id}`)}
                        className="text-primary-600 hover:underline"
                      >
                        {finding.asset_name}
                      </button>
                    )}
                    {!finding.asset_name && `Asset #${finding.asset_id}`}
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-gray-500">Severity</dt>
                  <dd className="font-medium text-gray-900">
                    <span className={`badge ${SEVERITY_COLORS[finding.severity] || 'badge-info'}`}>
                      {finding.severity.toUpperCase()}
                    </span>
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-gray-500">Category</dt>
                  <dd className="font-medium text-gray-900 capitalize">
                    {finding.category.replace('_', ' ')}
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-gray-500">Created</dt>
                  <dd className="font-medium text-gray-900">
                    {new Date(finding.created_at).toLocaleString()}
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-gray-500">Status</dt>
                  <dd className="font-medium text-gray-900">
                    <span className={`badge ${findingStatusBadgeClass(finding.status ?? 'open')}`}>
                      {findingStatusLabel(finding.status ?? 'open')}
                    </span>
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-gray-500">Assigned To</dt>
                  <dd className="font-medium text-gray-900">
                    {finding.assigned_to != null ? `User #${finding.assigned_to}` : 'Unassigned'}
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-gray-500">Version</dt>
                  <dd className="font-medium text-gray-900">{finding.version ?? 1}</dd>
                </div>
                <div>
                  <dt className="text-sm text-gray-500">First Seen</dt>
                  <dd className="font-medium text-gray-900">
                    {finding.first_seen_at ? new Date(finding.first_seen_at).toLocaleString() : '—'}
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-gray-500">Last Seen</dt>
                  <dd className="font-medium text-gray-900">
                    {finding.last_seen_at ? new Date(finding.last_seen_at).toLocaleString() : '—'}
                  </dd>
                </div>
                <div>
                  <dt className="text-sm text-gray-500">Resolved At</dt>
                  <dd className="font-medium text-gray-900">
                    {finding.resolved_at ? new Date(finding.resolved_at).toLocaleString() : '—'}
                  </dd>
                </div>
              </div>
            </dl>
          </div>
        </div>
      </div>
    </div>
  )
}
