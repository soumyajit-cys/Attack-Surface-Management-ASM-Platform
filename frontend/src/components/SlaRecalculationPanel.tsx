import { useState } from 'react'
import { Loader2, Play, Search } from 'lucide-react'

import { api, getApiErrorCode, getApiErrorMessage } from '../lib/api'
import type { SlaPolicy, SlaRecalculationRun } from '../lib/types'

interface SlaRecalculationPanelProps {
  policies: SlaPolicy[]
  canManage: boolean
  /** Poll cadence; exposed so tests can run without real delays. */
  pollIntervalMs?: number
}

type Mode = 'backfill' | 'recalculate'
type Scope = 'organization' | 'policy' | 'asset'

interface Params {
  mode: Mode
  asset_id?: number
  policy_id?: number
}

function paramKey(params: Params): string {
  return JSON.stringify(params)
}

function terminal(status: string): boolean {
  return status === 'completed' || status === 'failed'
}

function Counts({ run, preview }: { run: SlaRecalculationRun; preview: boolean }) {
  const rows: Array<[string, number]> = preview
    ? [
        ['Scanned', run.scanned],
        ['Would set a deadline', run.would_set],
        ['Would change', run.would_change],
        ['Would baseline alerts', run.would_baseline],
        ['Unchanged', run.unchanged],
        ['Ineligible', run.ineligible],
        ['Snapshot severity drift', run.snapshot_severity_drift],
      ]
    : [
        ['Scanned', run.scanned],
        ['Deadlines written', run.written],
        ['Alerts baselined', run.baselined],
        ['Unchanged', run.unchanged],
        ['Ineligible', run.ineligible],
      ]

  return (
    <dl className="grid grid-cols-2 sm:grid-cols-3 gap-3">
      {rows.map(([label, value]) => (
        <div key={label}>
          <dt className="text-xs text-gray-500">{label}</dt>
          <dd className="text-lg font-semibold text-gray-900">{value}</dd>
        </div>
      ))}
    </dl>
  )
}

/**
 * Admin recalculation/backfill panel.
 *
 * A run always starts with ``dry_run=true`` (Preview). "Run" stays disabled
 * until a preview with *identical* parameters completed. Only runs started in
 * this session are tracked -- there is no run-history endpoint.
 */
export function SlaRecalculationPanel({
  policies,
  canManage,
  pollIntervalMs = 2000,
}: SlaRecalculationPanelProps) {
  const [mode, setMode] = useState<Mode>('backfill')
  const [scope, setScope] = useState<Scope>('organization')
  const [policyId, setPolicyId] = useState('')
  const [assetId, setAssetId] = useState('')
  const [preview, setPreview] = useState<SlaRecalculationRun | null>(null)
  const [previewKey, setPreviewKey] = useState<string | null>(null)
  const [run, setRun] = useState<SlaRecalculationRun | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [liveMessage, setLiveMessage] = useState('')

  if (!canManage) {
    return null
  }

  const params = (): Params => {
    const next: Params = { mode }
    if (scope === 'policy' && policyId) next.policy_id = Number(policyId)
    if (scope === 'asset' && assetId) next.asset_id = Number(assetId)
    return next
  }

  const currentKey = paramKey(params())
  const previewReady = preview?.status === 'completed' && previewKey === currentKey
  const runInProgress =
    busy || (run != null && (run.status === 'pending' || run.status === 'running'))

  const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

  const poll = async (id: string, onUpdate: (value: SlaRecalculationRun) => void) => {
    let delay = pollIntervalMs
    // Bounded backoff so a long run keeps refreshing without hammering the API.
    for (let attempt = 0; attempt < 120; attempt += 1) {
      const current = await api.getSlaRecalculation(id)
      onUpdate(current)
      if (terminal(current.status)) return current
      await wait(delay)
      delay = Math.min(Math.round(delay * 1.5), Math.max(pollIntervalMs, 15000))
    }
    return null
  }

  const describe = (value: SlaRecalculationRun) => {
    if (value.status === 'failed') {
      return `Recalculation failed${value.error_detail ? `: ${value.error_detail}` : ''}.`
    }
    if (value.status === 'completed') {
      return value.dry_run ? 'Preview complete.' : 'Recalculation complete.'
    }
    return value.dry_run ? 'Preview running…' : 'Recalculation running…'
  }

  const handleError = (err: unknown) => {
    if (getApiErrorCode(err) === 'sla_recalc_in_progress') {
      setError(
        'Another SLA recalculation is already running for this organization. Try again when it finishes.',
      )
      setLiveMessage('Another recalculation is already running.')
      return
    }
    setError(getApiErrorMessage(err, 'Could not start the recalculation'))
    setLiveMessage('The recalculation request failed.')
  }

  const startPreview = async () => {
    setBusy(true)
    setError(null)
    setRun(null)
    setLiveMessage('Starting preview…')
    const snapshotKey = currentKey
    try {
      const created = await api.startSlaRecalculation({ ...params(), dry_run: true })
      setPreview(created)
      const finished = await poll(created.id, (value) => {
        setPreview(value)
        setLiveMessage(describe(value))
      })
      if (finished?.status === 'completed') {
        setPreviewKey(snapshotKey)
        setLiveMessage('Preview complete. Review the counts, then run.')
      } else if (finished?.status === 'failed') {
        setPreviewKey(null)
      }
    } catch (err) {
      setPreviewKey(null)
      handleError(err)
    } finally {
      setBusy(false)
    }
  }

  const startRun = async () => {
    setBusy(true)
    setError(null)
    setLiveMessage('Starting recalculation…')
    try {
      const created = await api.startSlaRecalculation({ ...params(), dry_run: false })
      setRun(created)
      await poll(created.id, (value) => {
        setRun(value)
        setLiveMessage(describe(value))
      })
    } catch (err) {
      handleError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="card p-6 space-y-4" aria-labelledby="sla-recalc-heading">
      <div>
        <h2 id="sla-recalc-heading" className="text-lg font-semibold text-gray-900">
          Recalculation and backfill
        </h2>
        <p className="text-sm text-gray-500 mt-1">
          Changes apply to findings evaluated from now on. Existing deadlines keep their stored
          snapshot unless a backfill rewrites them. Only runs started in this session are shown --
          there is no run-history endpoint yet.
        </p>
      </div>

      <div className="flex flex-wrap items-end gap-4">
        <div>
          <label htmlFor="sla-recalc-mode" className="block text-sm font-medium text-gray-700 mb-1">
            Mode
          </label>
          <select
            id="sla-recalc-mode"
            className="input w-44"
            value={mode}
            onChange={(event) => {
              setMode(event.target.value as Mode)
              setPreviewKey(null)
            }}
          >
            <option value="backfill">Backfill</option>
            <option value="recalculate">Recalculate</option>
          </select>
        </div>
        <div>
          <label
            htmlFor="sla-recalc-scope"
            className="block text-sm font-medium text-gray-700 mb-1"
          >
            Scope
          </label>
          <select
            id="sla-recalc-scope"
            className="input w-44"
            value={scope}
            onChange={(event) => {
              setScope(event.target.value as Scope)
              setPreviewKey(null)
            }}
          >
            <option value="organization">Entire organization</option>
            <option value="policy">One policy</option>
            <option value="asset">One asset</option>
          </select>
        </div>

        {scope === 'policy' && (
          <div>
            <label
              htmlFor="sla-recalc-policy"
              className="block text-sm font-medium text-gray-700 mb-1"
            >
              Policy
            </label>
            <select
              id="sla-recalc-policy"
              className="input w-52"
              value={policyId}
              onChange={(event) => {
                setPolicyId(event.target.value)
                setPreviewKey(null)
              }}
            >
              <option value="">Select a policy…</option>
              {policies
                .filter((policy) => !policy.archived)
                .map((policy) => (
                  <option key={policy.id} value={policy.id}>
                    {policy.name}
                  </option>
                ))}
            </select>
          </div>
        )}

        {scope === 'asset' && (
          <div>
            <label
              htmlFor="sla-recalc-asset"
              className="block text-sm font-medium text-gray-700 mb-1"
            >
              Asset ID
            </label>
            <input
              id="sla-recalc-asset"
              type="number"
              min={1}
              className="input w-36"
              value={assetId}
              onChange={(event) => {
                setAssetId(event.target.value)
                setPreviewKey(null)
              }}
            />
          </div>
        )}

        <button
          type="button"
          className="btn-secondary flex items-center gap-2"
          onClick={() => void startPreview()}
          disabled={runInProgress}
        >
          {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
          Preview
        </button>
        <button
          type="button"
          className="btn-primary flex items-center gap-2"
          onClick={() => void startRun()}
          disabled={!previewReady || runInProgress}
          title={
            previewReady ? undefined : 'Run a completed preview with the same parameters first'
          }
        >
          {runInProgress ? (
            <Loader2 className="w-4 h-4 animate-spin" />
          ) : (
            <Play className="w-4 h-4" />
          )}
          Run
        </button>
      </div>

      <p className="sr-only" aria-live="polite" role="status">
        {liveMessage}
      </p>

      {error && (
        <div role="alert" className="text-sm text-danger-600">
          {error}
        </div>
      )}

      {preview && (
        <div className="border border-gray-200 rounded-lg p-4 space-y-3">
          <h3 className="font-medium text-gray-900">
            Preview {preview.status === 'completed' ? 'counts' : `(${preview.status})`}
          </h3>
          <Counts run={preview} preview />
          {preview.status === 'completed' && previewKey !== currentKey && (
            <p className="text-sm text-amber-700" role="status">
              Parameters changed since this preview. Run a new preview to enable Run.
            </p>
          )}
        </div>
      )}

      {run && (
        <div className="border border-gray-200 rounded-lg p-4 space-y-3">
          <h3 className="font-medium text-gray-900">
            Run {run.status} {run.dry_run ? '(dry run)' : ''}
          </h3>
          <Counts run={run} preview={false} />
        </div>
      )}
    </section>
  )
}
