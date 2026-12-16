// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'

import { SlaRuleEditor } from './SlaRuleEditor'
import type { SlaRule } from '../lib/types'

const ruleA: SlaRule = {
  id: 1,
  rule_key: 'key-a',
  priority: 10,
  is_enabled: true,
  duration_days: 7,
  conditions: {
    schema_version: 1,
    conditions: [{ field: 'severity', op: 'in', value: ['high'] }],
  },
}

const ruleB: SlaRule = {
  id: 2,
  rule_key: 'key-b',
  priority: 20,
  is_enabled: true,
  duration_days: 14,
  conditions: {
    schema_version: 1,
    conditions: [{ field: 'category', op: 'in', value: ['tls'] }],
  },
}

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

function renderEditor(overrides: Partial<React.ComponentProps<typeof SlaRuleEditor>> = {}) {
  const onSaveRules = vi.fn().mockResolvedValue(undefined)
  const onReorder = vi.fn().mockResolvedValue(undefined)
  const onDelete = vi.fn()
  render(
    <SlaRuleEditor
      rules={[ruleA, ruleB]}
      onSaveRules={onSaveRules}
      onReorder={onReorder}
      onDelete={onDelete}
      {...overrides}
    />,
  )
  return { onSaveRules, onReorder, onDelete }
}

describe('SlaRuleEditor', () => {
  it('sends the complete rule list, keeping rule_key on existing rules', async () => {
    const { onSaveRules } = renderEditor()

    fireEvent.click(screen.getByRole('button', { name: /add rule/i }))
    fireEvent.click(screen.getByLabelText('Critical'))
    fireEvent.change(screen.getByLabelText('Duration (days)'), { target: { value: '5' } })
    fireEvent.click(screen.getByRole('button', { name: /save rule/i }))

    await waitFor(() => expect(onSaveRules).toHaveBeenCalledTimes(1))
    const payload = onSaveRules.mock.calls[0][0]
    expect(payload).toHaveLength(3)
    // Existing rules keep their stable keys; omitted rules would be deleted.
    expect(payload[0]).toMatchObject({ rule_key: 'key-a', priority: 10, duration_days: 7 })
    expect(payload[1]).toMatchObject({ rule_key: 'key-b', priority: 20 })
    // New rules have no key and are appended after the highest priority.
    expect(payload[2]).toMatchObject({
      priority: 30,
      duration_days: 5,
      conditions: {
        schema_version: 1,
        conditions: [{ field: 'severity', op: 'in', value: ['critical'] }],
      },
    })
    expect(payload[2].rule_key).toBeUndefined()
  })

  it('edits an existing rule without dropping its rule_key', async () => {
    const { onSaveRules } = renderEditor()

    fireEvent.click(screen.getByLabelText('Edit rule at priority 10'))
    fireEvent.change(screen.getByLabelText('Duration (days)'), { target: { value: '9' } })
    fireEvent.click(screen.getByRole('button', { name: /save rule/i }))

    await waitFor(() => expect(onSaveRules).toHaveBeenCalledTimes(1))
    const payload = onSaveRules.mock.calls[0][0]
    expect(payload).toHaveLength(2)
    expect(payload[0]).toMatchObject({ rule_key: 'key-a', priority: 10, duration_days: 9 })
    expect(payload[1]).toMatchObject({ rule_key: 'key-b' })
  })

  it('reorders through the reorder callback instead of rewriting priorities', async () => {
    const { onReorder, onSaveRules } = renderEditor()

    fireEvent.click(screen.getByLabelText('Move rule at priority 10 down'))

    await waitFor(() => expect(onReorder).toHaveBeenCalledWith([2, 1]))
    expect(onSaveRules).not.toHaveBeenCalled()
  })

  it('deletes through the delete callback', () => {
    const { onDelete } = renderEditor()
    fireEvent.click(screen.getByLabelText('Delete rule at priority 20'))
    expect(onDelete).toHaveBeenCalledWith(2)
  })

  it('warns about empty conditions and shadowed rules', () => {
    renderEditor({
      rules: [
        {
          ...ruleA,
          conditions: { schema_version: 1, conditions: [] },
        },
        ruleB,
      ],
    })
    expect(
      screen.getByText(/matches every finding and shadows the rules below it/i),
    ).toBeInTheDocument()
  })

  it('warns and disables publishing when no rule is enabled', () => {
    renderEditor({ rules: [{ ...ruleA, is_enabled: false }] })
    expect(
      screen.getByText(/publishing is disabled until at least one rule is enabled/i),
    ).toBeInTheDocument()
  })

  it('hides mutation controls when the caller is read-only', () => {
    renderEditor({ disabled: true })
    expect(screen.queryByRole('button', { name: /add rule/i })).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Edit rule at priority 10')).not.toBeInTheDocument()
  })
})
