import { useEffect, useRef, useState } from 'react'
import { useToast } from '../components/ui/Toaster'
import { api, getApiErrorCode, getApiErrorMessage } from '../lib/api'
import { useAuth } from '../contexts/AuthContext'
import { canManageSla } from '../lib/sla'
import { SlaRuleEditor } from '../components/SlaRuleEditor'
import { SlaRecalculationPanel } from '../components/SlaRecalculationPanel'
import type {
  SlaPolicy,
  SlaPolicyDetail,
  SlaPolicyVersion,
  SlaRule,
  SlaRuleInput,
} from '../lib/types'
import { Archive, ArrowLeft, Loader2, Plus, Star } from 'lucide-react'

interface ConfirmState {
  title: string
  body: string
  confirmLabel: string
  action: () => Promise<void>
}

const NOW_EFFECT =
  'This change applies to findings evaluated from now on and leaves existing deadlines unchanged.'

function statusBadge(version: SlaPolicyVersion): string {
  switch (version.status) {
    case 'published':
      return 'text-success-700 bg-success-100'
    case 'draft':
      return 'text-amber-700 bg-amber-100'
    default:
      return 'text-gray-600 bg-gray-100'
  }
}

function ReadOnlyRules({ rules }: { rules: SlaRule[] }) {
  if (!rules.length) {
    return <p className="text-sm text-gray-500">This version has no rules.</p>
  }
  return (
    <div className="overflow-x-auto border border-gray-200 rounded-lg">
      <table className="w-full">
        <thead>
          <tr className="border-b border-gray-200 bg-gray-50">
            <th className="px-3 py-2 text-left text-xs font-medium text-gray-500 uppercase">
              Priority
            </th>
            <th className="px-3 py-2 text-left text-xs font-medium text-gray-500 uppercase">
              Conditions
            </th>
            <th className="px-3 py-2 text-left text-xs font-medium text-gray-500 uppercase">
              Duration
            </th>
            <th className="px-3 py-2 text-left text-xs font-medium text-gray-500 uppercase">
              Enabled
            </th>
          </tr>
        </thead>
        <tbody className="divide-y divide-gray-200">
          {rules.map((rule) => (
            <tr key={rule.id}>
              <td className="px-3 py-3 text-sm text-gray-700">{rule.priority}</td>
              <td className="px-3 py-3 text-sm text-gray-700">
                {rule.conditions?.conditions?.length
                  ? rule.conditions.conditions
                      .map(
                        (condition) =>
                          `${condition.field} ${condition.op} ${
                            Array.isArray(condition.value)
                              ? condition.value.join(', ')
                              : String(condition.value)
                          }`,
                      )
                      .join(' and ')
                  : 'Matches everything'}
              </td>
              <td className="px-3 py-3 text-sm text-gray-700">
                {rule.duration_days} day{rule.duration_days === 1 ? '' : 's'}
              </td>
              <td className="px-3 py-3 text-sm">
                <span className={`badge ${rule.is_enabled ? 'badge-low' : 'badge-info'}`}>
                  {rule.is_enabled ? 'Enabled' : 'Disabled'}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function ConfirmDialog({ state, onClose }: { state: ConfirmState; onClose: () => void }) {
  const confirmRef = useRef<HTMLButtonElement>(null)
  const previousFocus = useRef<HTMLElement | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    previousFocus.current = document.activeElement as HTMLElement | null
    confirmRef.current?.focus()
    return () => {
      previousFocus.current?.focus?.()
    }
  }, [])

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="sla-confirm-title"
        className="card p-6 max-w-lg w-full space-y-4"
      >
        <h2 id="sla-confirm-title" className="text-lg font-semibold text-gray-900">
          {state.title}
        </h2>
        <p className="text-sm text-gray-600">{state.body}</p>
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button
            ref={confirmRef}
            type="button"
            className="btn-primary"
            disabled={busy}
            onClick={async () => {
              setBusy(true)
              try {
                await state.action()
              } finally {
                setBusy(false)
                onClose()
              }
            }}
          >
            {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : state.confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}

export function SlaPolicies() {
  const { user } = useAuth()
  const { addToast } = useToast()
  const canManage = canManageSla(user)

  const [policies, setPolicies] = useState<SlaPolicy[]>([])
  const [loading, setLoading] = useState(true)
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const [detail, setDetail] = useState<SlaPolicyDetail | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [activeRules, setActiveRules] = useState<SlaRule[]>([])
  const [draft, setDraft] = useState<SlaPolicyVersion | null>(null)
  const [draftRules, setDraftRules] = useState<SlaRule[]>([])
  // ETag is intentionally component state only (never localStorage).
  const [etag, setEtag] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [conflict, setConflict] = useState(false)
  const [confirm, setConfirm] = useState<ConfirmState | null>(null)
  const [showCreate, setShowCreate] = useState(false)
  const [newName, setNewName] = useState('')
  const [newDescription, setNewDescription] = useState('')

  const loadPolicies = async () => {
    setLoading(true)
    try {
      const data = await api.listSlaPolicies(true)
      setPolicies(data)
    } catch (err) {
      addToast({
        type: 'error',
        title: 'Failed to load SLA policies',
        message: getApiErrorMessage(err),
      })
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void loadPolicies()
  }, [])

  const selectPolicy = async (policyId: number) => {
    setSelectedId(policyId)
    setDetailLoading(true)
    setError(null)
    setConflict(false)
    setDraft(null)
    setDraftRules([])
    setEtag(null)
    try {
      const loaded = await api.getSlaPolicy(policyId)
      setDetail(loaded)
      const active = loaded.versions.find((version) => version.id === loaded.active_version_id)
      if (active) {
        const { data } = await api.getSlaPolicyVersion(policyId, active.id)
        setActiveRules(data.rules)
      } else {
        setActiveRules([])
      }
      const draftVersion = loaded.versions.find((version) => version.status === 'draft') ?? null
      if (draftVersion && canManage) {
        const result = await api.getSlaPolicyVersion(policyId, draftVersion.id)
        setDraft(draftVersion)
        setDraftRules(result.data.rules)
        setEtag(result.etag)
      } else if (draftVersion) {
        setDraft(draftVersion)
        const { data } = await api.getSlaPolicyVersion(policyId, draftVersion.id)
        setDraftRules(data.rules)
      }
    } catch (err) {
      addToast({ type: 'error', title: 'Failed to load policy', message: getApiErrorMessage(err) })
    } finally {
      setDetailLoading(false)
    }
  }

  const handleMutationError = async (err: unknown) => {
    const code = getApiErrorCode(err)
    if (code === 'sla_version_conflict') {
      setConflict(true)
      return
    }
    if (code === 'precondition_required') {
      // A 428 means the client sent no/stale If-Match: a client defect.
      // Reload the draft, then surface the generic error (selectPolicy clears
      // the error banner, so set it afterwards).
      if (selectedId != null) {
        await selectPolicy(selectedId)
      }
      setError('The editor is out of date. Reload the draft and try again.')
      return
    }
    setError(getApiErrorMessage(err))
  }

  const mutate = async (action: () => Promise<void>) => {
    setBusy(true)
    setError(null)
    try {
      await action()
    } catch (err) {
      await handleMutationError(err)
    } finally {
      setBusy(false)
    }
  }

  const saveRules = async (rules: SlaRuleInput[]) => {
    if (!detail || !draft) return
    await mutate(async () => {
      const result = await api.putSlaRules(detail.id, draft.id, rules, etag)
      setDraftRules(result.data.rules)
      setEtag(result.etag)
      addToast({ type: 'success', title: 'Draft rules saved' })
    })
  }

  const reorderRules = async (orderedRuleIds: number[]) => {
    if (!detail || !draft) return
    await mutate(async () => {
      const result = await api.reorderSlaRules(detail.id, draft.id, orderedRuleIds, etag)
      setDraftRules(result.data.rules)
      setEtag(result.etag)
    })
  }

  const deleteRule = (ruleId: number) => {
    if (!detail || !draft) return
    setConfirm({
      title: 'Delete this rule?',
      body: `The rule is removed from the draft immediately. ${NOW_EFFECT}`,
      confirmLabel: 'Delete rule',
      action: async () => {
        await mutate(async () => {
          const result = await api.deleteSlaRule(detail.id, draft.id, ruleId, etag)
          setDraftRules(result.data.rules)
          setEtag(result.etag)
        })
      },
    })
  }

  const reloadSelected = async () => {
    if (selectedId != null) await selectPolicy(selectedId)
  }

  const openConfirm = (state: ConfirmState) => setConfirm(state)

  const withReload = (action: () => Promise<void>, success: string) => async () => {
    await mutate(async () => {
      await action()
      await loadPolicies()
      await reloadSelected()
      addToast({ type: 'success', title: success })
    })
  }

  const publishDraft = () => {
    if (!detail || !draft) return
    openConfirm({
      title: 'Publish this draft version?',
      body: `The draft becomes immutable and can then be activated. ${NOW_EFFECT}`,
      confirmLabel: 'Publish',
      action: withReload(async () => {
        const result = await api.publishSlaVersion(detail.id, draft.id, etag)
        setEtag(result.etag)
      }, 'Draft version published'),
    })
  }

  const activateVersion = (version: SlaPolicyVersion) => {
    if (!detail) return
    openConfirm({
      title: `Activate version ${version.version_number}?`,
      body: `Activating an older version is a rollback. ${NOW_EFFECT}`,
      confirmLabel: 'Activate',
      action: withReload(
        () => api.activateSlaPolicy(detail.id, version.id).then(() => undefined),
        `Version ${version.version_number} activated`,
      ),
    })
  }

  const deactivatePolicy = () => {
    if (!detail) return
    openConfirm({
      title: 'Deactivate this policy?',
      body: `Findings will fall back to the organization default or built-in durations. ${NOW_EFFECT}`,
      confirmLabel: 'Deactivate',
      action: withReload(
        () => api.deactivateSlaPolicy(detail.id).then(() => undefined),
        'Policy deactivated',
      ),
    })
  }

  const archivePolicy = () => {
    if (!detail) return
    openConfirm({
      title: 'Archive this policy?',
      body: `Archived policies stay readable but cannot be assigned or activated. ${NOW_EFFECT}`,
      confirmLabel: 'Archive',
      action: withReload(
        () => api.archiveSlaPolicy(detail.id).then(() => undefined),
        'Policy archived',
      ),
    })
  }

  const makeDefault = () => {
    if (!detail) return
    openConfirm({
      title: 'Set as the organization default?',
      body: `Assets without an assignment will use this policy. ${NOW_EFFECT}`,
      confirmLabel: 'Set default',
      action: withReload(
        () => api.setDefaultSlaPolicy(detail.id).then(() => undefined),
        'Default policy updated',
      ),
    })
  }

  const createDraftFrom = (version: SlaPolicyVersion) => {
    if (!detail) return
    void mutate(async () => {
      const result = await api.createSlaPolicyVersion(detail.id, { from_version_id: version.id })
      addToast({ type: 'success', title: `Draft created from version ${version.version_number}` })
      await reloadSelected()
      setDraftRules(result.data.rules)
      setEtag(result.etag)
    })
  }

  const createPolicy = async () => {
    if (!newName.trim()) return
    setBusy(true)
    setError(null)
    try {
      const created = await api.createSlaPolicy({
        name: newName.trim(),
        description: newDescription.trim() || null,
      })
      setShowCreate(false)
      setNewName('')
      setNewDescription('')
      await loadPolicies()
      await selectPolicy(created.policy.id)
      // A brand-new policy already has a draft; load its (empty) rules.
      const draftResult = await api.getSlaPolicyVersion(created.policy.id, created.draft.id)
      setDraft(created.draft)
      setDraftRules(draftResult.data.rules)
      setEtag(draftResult.etag)
      addToast({ type: 'success', title: 'SLA policy created' })
    } catch (err) {
      await handleMutationError(err)
    } finally {
      setBusy(false)
    }
  }

  const hasEnabledRule = draftRules.some((rule) => rule.is_enabled)
  const publishedVersions =
    detail?.versions.filter((version) => version.status === 'published') ?? []

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">SLA policies</h1>
          <p className="text-gray-600">
            Deadlines are resolved per asset and pinned to each finding at evaluation time.
          </p>
        </div>
        {canManage && (
          <button
            type="button"
            className="btn-primary flex items-center gap-2"
            onClick={() => setShowCreate(true)}
          >
            <Plus className="w-4 h-4" /> New policy
          </button>
        )}
      </div>

      {showCreate && canManage && (
        <form
          className="card p-6 space-y-4"
          onSubmit={(event) => {
            event.preventDefault()
            void createPolicy()
          }}
        >
          <h2 className="text-lg font-semibold text-gray-900">Create policy</h2>
          <div>
            <label htmlFor="sla-new-name" className="block text-sm font-medium text-gray-700 mb-1">
              Name
            </label>
            <input
              id="sla-new-name"
              className="input"
              value={newName}
              maxLength={128}
              onChange={(event) => setNewName(event.target.value)}
            />
          </div>
          <div>
            <label
              htmlFor="sla-new-description"
              className="block text-sm font-medium text-gray-700 mb-1"
            >
              Description
            </label>
            <textarea
              id="sla-new-description"
              className="input"
              rows={2}
              value={newDescription}
              onChange={(event) => setNewDescription(event.target.value)}
            />
          </div>
          <div className="flex gap-2">
            <button type="submit" className="btn-primary" disabled={busy || !newName.trim()}>
              Create
            </button>
            <button type="button" className="btn-secondary" onClick={() => setShowCreate(false)}>
              Cancel
            </button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="card p-4">
          <h2 className="font-semibold text-gray-900 mb-3">Policies</h2>
          {loading ? (
            <div className="flex justify-center py-6">
              <Loader2 className="w-5 h-5 animate-spin text-primary-600" />
            </div>
          ) : policies.length === 0 ? (
            <p className="text-sm text-gray-500">No SLA policies yet.</p>
          ) : (
            <ul className="space-y-1">
              {policies.map((policy) => (
                <li key={policy.id}>
                  <button
                    type="button"
                    onClick={() => void selectPolicy(policy.id)}
                    aria-current={selectedId === policy.id ? 'true' : undefined}
                    className={`w-full text-left px-3 py-2 rounded-lg ${
                      selectedId === policy.id
                        ? 'bg-primary-50 text-primary-700'
                        : 'hover:bg-gray-50'
                    }`}
                  >
                    <span className="font-medium">{policy.name}</span>
                    <span className="ml-2 inline-flex flex-wrap gap-1 align-middle">
                      {policy.is_default && <span className="badge badge-info">Default</span>}
                      {policy.archived && <span className="badge badge-low">Archived</span>}
                      {policy.has_draft && (
                        <span className="badge badge-medium">Draft pending</span>
                      )}
                    </span>
                    <span className="block text-xs text-gray-500 mt-0.5">
                      {policy.active_version_number != null
                        ? `Active v${policy.active_version_number}`
                        : 'No active version'}
                      {policy.assignment_count > 0
                        ? ` · ${policy.assignment_count} assignment(s)`
                        : ''}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="lg:col-span-2 space-y-6">
          {!selectedId && (
            <div className="card p-8 text-center text-gray-500">
              Select a policy to view its rules.
            </div>
          )}

          {detailLoading && (
            <div className="card p-8 flex justify-center">
              <Loader2 className="w-6 h-6 animate-spin text-primary-600" />
            </div>
          )}

          {detail && !detailLoading && (
            <>
              <div className="card p-6 space-y-3">
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        className="p-1 rounded hover:bg-gray-100"
                        aria-label="Back to policy list"
                        onClick={() => {
                          setSelectedId(null)
                          setDetail(null)
                        }}
                      >
                        <ArrowLeft className="w-4 h-4" />
                      </button>
                      <h2 className="text-lg font-semibold text-gray-900">{detail.name}</h2>
                      {detail.is_default && <span className="badge badge-info">Default</span>}
                      {detail.archived && <span className="badge badge-low">Archived</span>}
                    </div>
                    {detail.description && (
                      <p className="text-sm text-gray-600 mt-1">{detail.description}</p>
                    )}
                  </div>
                  {canManage && !detail.archived && (
                    <div className="flex flex-wrap gap-2">
                      {!detail.is_default && (
                        <button
                          type="button"
                          className="btn-secondary flex items-center gap-1"
                          onClick={makeDefault}
                        >
                          <Star className="w-4 h-4" /> Set default
                        </button>
                      )}
                      <button type="button" className="btn-secondary" onClick={deactivatePolicy}>
                        Deactivate
                      </button>
                      <button
                        type="button"
                        className="btn-secondary flex items-center gap-1"
                        onClick={archivePolicy}
                      >
                        <Archive className="w-4 h-4" /> Archive
                      </button>
                    </div>
                  )}
                </div>

                {conflict && (
                  <div
                    role="alert"
                    className="flex items-center justify-between gap-4 border border-danger-200 bg-danger-50 rounded-lg px-4 py-3"
                  >
                    <span className="text-sm text-danger-700">
                      Someone else changed this draft. Reload to get the latest version before
                      saving again.
                    </span>
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() => void reloadSelected()}
                    >
                      Reload
                    </button>
                  </div>
                )}
                {error && (
                  <div role="alert" className="text-sm text-danger-600">
                    {error}
                  </div>
                )}
              </div>

              <div className="card p-6 space-y-4">
                <h3 className="text-lg font-semibold text-gray-900">Active version rules</h3>
                <ReadOnlyRules rules={activeRules} />
              </div>

              {draft && (
                <div className="card p-6 space-y-4">
                  <SlaRuleEditor
                    rules={draftRules}
                    disabled={!canManage}
                    saving={busy}
                    onSaveRules={saveRules}
                    onReorder={reorderRules}
                    onDelete={deleteRule}
                  />
                  {canManage && (
                    <div className="flex items-center gap-2 border-t border-gray-200 pt-4">
                      <button
                        type="button"
                        className="btn-primary"
                        onClick={publishDraft}
                        disabled={busy || !hasEnabledRule}
                        title={
                          hasEnabledRule ? undefined : 'Enable at least one rule before publishing'
                        }
                      >
                        Publish draft
                      </button>
                      <span className="text-sm text-gray-500">Draft v{draft.version_number}</span>
                    </div>
                  )}
                </div>
              )}

              <div className="card p-6 space-y-3">
                <h3 className="text-lg font-semibold text-gray-900">Version history</h3>
                <div className="overflow-x-auto">
                  <table className="w-full">
                    <thead>
                      <tr className="border-b border-gray-200">
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-500 uppercase">
                          Version
                        </th>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-500 uppercase">
                          Status
                        </th>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-500 uppercase">
                          Published
                        </th>
                        <th className="px-3 py-2 text-right text-xs font-medium text-gray-500 uppercase">
                          Actions
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-200">
                      {detail.versions.map((version) => (
                        <tr key={version.id}>
                          <td className="px-3 py-2 text-sm text-gray-700">
                            v{version.version_number}
                            {detail.active_version_id === version.id && (
                              <span className="ml-2 badge badge-info">Active</span>
                            )}
                          </td>
                          <td className="px-3 py-2 text-sm">
                            <span className={`badge ${statusBadge(version)}`}>
                              {version.status}
                            </span>
                          </td>
                          <td className="px-3 py-2 text-sm text-gray-500">
                            {version.published_at
                              ? new Date(version.published_at).toLocaleString()
                              : '—'}
                          </td>
                          <td className="px-3 py-2 text-right">
                            {canManage && !detail.archived && (
                              <div className="flex justify-end gap-2">
                                {version.status === 'published' &&
                                  version.id !== detail.active_version_id && (
                                    <button
                                      type="button"
                                      className="text-sm text-primary-600 hover:underline"
                                      onClick={() => activateVersion(version)}
                                    >
                                      Activate
                                    </button>
                                  )}
                                {version.status === 'published' && !detail.has_draft && (
                                  <button
                                    type="button"
                                    className="text-sm text-primary-600 hover:underline"
                                    onClick={() => createDraftFrom(version)}
                                  >
                                    Create draft from this version
                                  </button>
                                )}
                              </div>
                            )}
                          </td>
                        </tr>
                      ))}
                      {detail.versions.length === 0 && (
                        <tr>
                          <td colSpan={4} className="px-3 py-6 text-center text-sm text-gray-500">
                            No versions yet.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
                {canManage &&
                  publishedVersions.length > 0 &&
                  !detail.has_draft &&
                  !detail.archived && (
                    <p className="text-sm text-gray-500">
                      Active version is v{detail.active_version_number ?? '—'}. Use "Create draft
                      from this version" to start a new draft from any published version.
                    </p>
                  )}
              </div>
            </>
          )}
        </div>
      </div>

      <SlaRecalculationPanel policies={policies} canManage={canManage} />

      {confirm && <ConfirmDialog state={confirm} onClose={() => setConfirm(null)} />}
    </div>
  )
}
