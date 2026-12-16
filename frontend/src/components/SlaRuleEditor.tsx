import { useMemo, useState } from 'react'
import { ArrowDown, ArrowUp, Pencil, Plus, Trash2 } from 'lucide-react'

import {
  SLA_CATEGORIES,
  SLA_SEVERITIES,
  conditionSummary,
  hasEmptyConditions,
  humanizeSlaValue,
  shadowsRulesBelow,
} from '../lib/sla'
import type { SlaConditionDocument, SlaRule, SlaRuleInput } from '../lib/types'

interface SlaRuleEditorProps {
  rules: SlaRule[]
  disabled?: boolean
  saving?: boolean
  onSaveRules: (rules: SlaRuleInput[]) => Promise<void>
  onReorder: (orderedRuleIds: number[]) => Promise<void>
  onDelete: (ruleId: number) => void
}

interface RuleFormState {
  id: number | null
  ruleKey: string | null
  priority: number | null
  severities: string[]
  categories: string[]
  duration: string
  enabled: boolean
  errors: string[]
}

const EMPTY_FORM: RuleFormState = {
  id: null,
  ruleKey: null,
  priority: null,
  severities: [],
  categories: [],
  duration: '7',
  enabled: true,
  errors: [],
}

function valuesFor(conditions: SlaConditionDocument | null | undefined, field: string): string[] {
  const clause = conditions?.conditions?.find((condition) => condition.field === field)
  if (!clause) return []
  if (Array.isArray(clause.value)) return clause.value.map(String)
  return [String(clause.value)]
}

function formFromRule(rule: SlaRule): RuleFormState {
  return {
    id: rule.id,
    ruleKey: rule.rule_key,
    priority: rule.priority,
    severities: valuesFor(rule.conditions, 'severity'),
    categories: valuesFor(rule.conditions, 'category'),
    duration: String(rule.duration_days),
    enabled: rule.is_enabled,
    errors: [],
  }
}

function conditionsFor(form: RuleFormState): SlaConditionDocument {
  const conditions: SlaConditionDocument['conditions'] = []
  if (form.severities.length) {
    conditions.push({ field: 'severity', op: 'in', value: form.severities })
  }
  if (form.categories.length) {
    conditions.push({ field: 'category', op: 'in', value: form.categories })
  }
  return { schema_version: 1, conditions }
}

function toggle(list: string[], value: string): string[] {
  return list.includes(value) ? list.filter((item) => item !== value) : [...list, value]
}

/**
 * Draft-rule editor. Every save is a FULL replacement of the version's rule
 * list: omitted rules are deleted by the backend, so the component always
 * serializes the complete list and keeps ``rule_key`` on existing rules.
 *
 * Reordering always goes through the dedicated reorder endpoint via
 * ``onReorder`` -- the component never rewrites priorities locally.
 */
export function SlaRuleEditor({
  rules,
  disabled = false,
  saving = false,
  onSaveRules,
  onReorder,
  onDelete,
}: SlaRuleEditorProps) {
  const [form, setForm] = useState<RuleFormState>(EMPTY_FORM)
  const [formOpen, setFormOpen] = useState(false)

  const sorted = useMemo(
    () => [...rules].sort((a, b) => a.priority - b.priority || a.id - b.id),
    [rules],
  )
  const enabledCount = sorted.filter((rule) => rule.is_enabled).length
  const maxPriority = sorted.reduce((max, rule) => Math.max(max, rule.priority), 0)

  const openCreate = () => {
    setForm({ ...EMPTY_FORM, priority: maxPriority + 10 })
    setFormOpen(true)
  }

  const openEdit = (rule: SlaRule) => {
    setForm(formFromRule(rule))
    setFormOpen(true)
  }

  const submit = async () => {
    const duration = Number(form.duration)
    const errors: string[] = []
    if (!Number.isInteger(duration) || duration < 1) {
      errors.push('Duration must be a whole number of days, at least 1.')
    }
    if (errors.length) {
      setForm((current) => ({ ...current, errors }))
      return
    }

    const priority = form.priority ?? maxPriority + 10
    const nextRule: SlaRuleInput = {
      priority,
      is_enabled: form.enabled,
      duration_days: duration,
      conditions: conditionsFor(form),
      ...(form.ruleKey ? { rule_key: form.ruleKey } : {}),
    }

    const next = sorted
      .filter((rule) => rule.id !== form.id)
      .map<SlaRuleInput>((rule) => ({
        rule_key: rule.rule_key,
        priority: rule.priority,
        is_enabled: rule.is_enabled,
        duration_days: rule.duration_days,
        conditions: rule.conditions,
      }))
    next.push(nextRule)
    next.sort((a, b) => a.priority - b.priority)

    await onSaveRules(next)
    setFormOpen(false)
    setForm(EMPTY_FORM)
  }

  const move = async (index: number, direction: -1 | 1) => {
    const target = index + direction
    if (target < 0 || target >= sorted.length) return
    const reordered = [...sorted]
    const [removed] = reordered.splice(index, 1)
    reordered.splice(target, 0, removed)
    await onReorder(reordered.map((rule) => rule.id))
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h3 className="text-lg font-semibold text-gray-900">Draft rules</h3>
        {!disabled && (
          <button
            type="button"
            className="btn-secondary flex items-center gap-2"
            onClick={openCreate}
          >
            <Plus className="w-4 h-4" /> Add rule
          </button>
        )}
      </div>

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
              {!disabled && (
                <th className="px-3 py-2 text-right text-xs font-medium text-gray-500 uppercase">
                  Actions
                </th>
              )}
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-200">
            {sorted.map((rule, index) => (
              <tr key={rule.id} className={rule.is_enabled ? '' : 'opacity-60'}>
                <td className="px-3 py-3 text-sm text-gray-700">{rule.priority}</td>
                <td className="px-3 py-3 text-sm text-gray-700">
                  {conditionSummary(rule.conditions)}
                  {hasEmptyConditions(rule.conditions) && (
                    <p className="text-xs text-amber-700 mt-1" role="note">
                      Matches every finding and shadows the rules below it.
                      {shadowsRulesBelow(rule, sorted) ? '' : ' (no lower enabled rule)'}
                    </p>
                  )}
                </td>
                <td className="px-3 py-3 text-sm text-gray-700">
                  {rule.duration_days} day{rule.duration_days === 1 ? '' : 's'}
                </td>
                <td className="px-3 py-3 text-sm">
                  <span className={`badge ${rule.is_enabled ? 'badge-low' : 'badge-info'}`}>
                    {rule.is_enabled ? 'Enabled' : 'Disabled'}
                  </span>
                </td>
                {!disabled && (
                  <td className="px-3 py-3">
                    <div className="flex items-center justify-end gap-1">
                      <button
                        type="button"
                        className="p-1.5 rounded hover:bg-gray-100 disabled:opacity-40"
                        onClick={() => void move(index, -1)}
                        disabled={index === 0 || saving}
                        aria-label={`Move rule at priority ${rule.priority} up`}
                      >
                        <ArrowUp className="w-4 h-4" />
                      </button>
                      <button
                        type="button"
                        className="p-1.5 rounded hover:bg-gray-100 disabled:opacity-40"
                        onClick={() => void move(index, 1)}
                        disabled={index === sorted.length - 1 || saving}
                        aria-label={`Move rule at priority ${rule.priority} down`}
                      >
                        <ArrowDown className="w-4 h-4" />
                      </button>
                      <button
                        type="button"
                        className="p-1.5 rounded hover:bg-gray-100"
                        onClick={() => openEdit(rule)}
                        aria-label={`Edit rule at priority ${rule.priority}`}
                      >
                        <Pencil className="w-4 h-4" />
                      </button>
                      <button
                        type="button"
                        className="p-1.5 rounded hover:bg-danger-50 text-danger-600"
                        onClick={() => onDelete(rule.id)}
                        aria-label={`Delete rule at priority ${rule.priority}`}
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </td>
                )}
              </tr>
            ))}
            {sorted.length === 0 && (
              <tr>
                <td colSpan={disabled ? 4 : 5} className="px-3 py-8 text-center text-gray-500">
                  No rules yet. Add at least one rule to publish this version.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {enabledCount === 0 && (
        <p className="text-sm text-amber-700" role="status">
          No enabled rules: publishing is disabled until at least one rule is enabled.
        </p>
      )}

      {formOpen && !disabled && (
        <form
          className="border border-gray-200 rounded-lg p-4 space-y-4 bg-gray-50"
          onSubmit={(event) => {
            event.preventDefault()
            void submit()
          }}
        >
          <h4 className="font-medium text-gray-900">
            {form.id == null ? 'Add rule' : `Edit rule (priority ${form.priority})`}
          </h4>

          <fieldset>
            <legend className="text-sm font-medium text-gray-700 mb-2">Severities</legend>
            <div className="flex flex-wrap gap-3">
              {SLA_SEVERITIES.map((severity) => (
                <label key={severity} className="flex items-center gap-2 text-sm text-gray-700">
                  <input
                    type="checkbox"
                    checked={form.severities.includes(severity)}
                    onChange={() =>
                      setForm((current) => ({
                        ...current,
                        severities: toggle(current.severities, severity),
                      }))
                    }
                  />
                  {humanizeSlaValue(severity)}
                </label>
              ))}
            </div>
          </fieldset>

          <fieldset>
            <legend className="text-sm font-medium text-gray-700 mb-2">Categories</legend>
            <div className="flex flex-wrap gap-3">
              {SLA_CATEGORIES.map((category) => (
                <label key={category} className="flex items-center gap-2 text-sm text-gray-700">
                  <input
                    type="checkbox"
                    checked={form.categories.includes(category)}
                    onChange={() =>
                      setForm((current) => ({
                        ...current,
                        categories: toggle(current.categories, category),
                      }))
                    }
                  />
                  {humanizeSlaValue(category)}
                </label>
              ))}
            </div>
          </fieldset>

          <div className="flex flex-wrap items-end gap-4">
            <div>
              <label
                htmlFor="sla-rule-duration"
                className="block text-sm font-medium text-gray-700 mb-1"
              >
                Duration (days)
              </label>
              <input
                id="sla-rule-duration"
                type="number"
                min={1}
                step={1}
                className="input w-32"
                value={form.duration}
                onChange={(event) =>
                  setForm((current) => ({ ...current, duration: event.target.value }))
                }
              />
            </div>
            <label className="flex items-center gap-2 text-sm text-gray-700 pb-2">
              <input
                type="checkbox"
                checked={form.enabled}
                onChange={(event) =>
                  setForm((current) => ({ ...current, enabled: event.target.checked }))
                }
              />
              Enabled
            </label>
          </div>

          {form.severities.length === 0 && form.categories.length === 0 && (
            <p className="text-sm text-amber-700" role="note">
              No conditions selected: this rule matches every finding and shadows the rules below
              it.
            </p>
          )}

          {form.errors.length > 0 && (
            <div role="alert" className="text-sm text-danger-600 space-y-1">
              {form.errors.map((error) => (
                <p key={error}>{error}</p>
              ))}
            </div>
          )}

          <div className="flex items-center gap-2">
            <button type="submit" className="btn-primary" disabled={saving}>
              {saving ? 'Saving…' : 'Save rule'}
            </button>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => {
                setFormOpen(false)
                setForm(EMPTY_FORM)
              }}
            >
              Cancel
            </button>
          </div>
        </form>
      )}
    </div>
  )
}
