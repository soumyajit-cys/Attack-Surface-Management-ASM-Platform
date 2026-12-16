// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'

vi.mock('../lib/api', () => ({
  api: {
    listSlaPolicies: vi.fn(),
    getSlaPolicy: vi.fn(),
    getSlaPolicyVersion: vi.fn(),
    createSlaPolicy: vi.fn(),
    createSlaPolicyVersion: vi.fn(),
    putSlaRules: vi.fn(),
    deleteSlaRule: vi.fn(),
    reorderSlaRules: vi.fn(),
    publishSlaVersion: vi.fn(),
    activateSlaPolicy: vi.fn(),
    deactivateSlaPolicy: vi.fn(),
    archiveSlaPolicy: vi.fn(),
    setDefaultSlaPolicy: vi.fn(),
    startSlaRecalculation: vi.fn(),
    getSlaRecalculation: vi.fn(),
  },
  getApiErrorMessage: vi.fn(() => 'load failed'),
  getApiErrorCode: vi.fn(),
}))

vi.mock('../contexts/AuthContext', () => ({
  useAuth: vi.fn(),
}))

vi.mock('../components/ui/Toaster', () => ({
  useToast: () => ({ addToast: vi.fn() }),
}))

import { SlaPolicies } from './SlaPolicies'
import { api, getApiErrorCode } from '../lib/api'
import { useAuth } from '../contexts/AuthContext'
import type {
  SlaPolicyDetail,
  SlaPolicyVersion,
  SlaPolicyVersionDetail,
  SlaRule,
} from '../lib/types'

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

const published: SlaPolicyVersion = {
  id: 2,
  policy_id: 1,
  version_number: 1,
  status: 'published',
  edit_version: 2,
  notes: null,
  published_at: '2026-01-01T00:00:00Z',
  created_at: '2026-01-01T00:00:00Z',
}

const draftVersion: SlaPolicyVersion = {
  id: 3,
  policy_id: 1,
  version_number: 2,
  status: 'draft',
  edit_version: 7,
  notes: null,
  published_at: null,
  created_at: '2026-01-02T00:00:00Z',
}

const detail: SlaPolicyDetail = {
  id: 1,
  organization_id: 1,
  name: 'Standard',
  description: 'Default policy',
  active_version_id: 2,
  archived_at: null,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-02T00:00:00Z',
  is_default: true,
  archived: false,
  active_version_number: 1,
  has_draft: true,
  assignment_count: 1,
  versions: [draftVersion, published],
}

const listItem = {
  ...detail,
  version: undefined,
}

function versionDetail(version: SlaPolicyVersion, rules: SlaRule[]): SlaPolicyVersionDetail {
  return { ...version, rules }
}

function signIn(permissions: string[]) {
  vi.mocked(useAuth).mockReturnValue({
    user: { id: 1, username: 'admin', role: 'admin', permissions } as never,
  } as never)
}

function primeApi() {
  vi.mocked(api.listSlaPolicies).mockResolvedValue([listItem as never])
  vi.mocked(api.getSlaPolicy).mockResolvedValue(detail)
  vi.mocked(api.getSlaPolicyVersion).mockImplementation(async (_policyId, versionId) =>
    versionId === draftVersion.id
      ? { data: versionDetail(draftVersion, [ruleA, ruleB]), etag: '"7"' }
      : { data: versionDetail(published, [ruleA]), etag: null },
  )
}

async function openPolicy() {
  render(<SlaPolicies />)
  const button = await screen.findByRole('button', { name: /Standard/ })
  fireEvent.click(button)
  await screen.findByText('Draft rules')
}

beforeEach(() => {
  primeApi()
  vi.mocked(getApiErrorCode).mockReturnValue(undefined)
  signIn(['org:manage'])
})

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('SlaPolicies', () => {
  it('sends the stored ETag on mutation and keeps the new one in memory', async () => {
    vi.mocked(api.reorderSlaRules).mockResolvedValue({
      data: versionDetail(draftVersion, [ruleB, ruleA]),
      etag: '"8"',
    })

    await openPolicy()
    fireEvent.click(screen.getByLabelText('Move rule at priority 20 up'))

    await waitFor(() => expect(api.reorderSlaRules).toHaveBeenCalledWith(1, 3, [2, 1], '"7"'))
  })

  it('shows a conflict banner with Reload on 409 sla_version_conflict', async () => {
    vi.mocked(getApiErrorCode).mockReturnValue('sla_version_conflict')
    vi.mocked(api.reorderSlaRules).mockRejectedValue(new Error('conflict'))

    await openPolicy()
    fireEvent.click(screen.getByLabelText('Move rule at priority 20 up'))

    expect(await screen.findByText(/someone else changed this draft/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /reload/i })).toBeInTheDocument()
  })

  it('treats 428 as a client defect, shows a generic error and reloads', async () => {
    vi.mocked(getApiErrorCode).mockReturnValue('precondition_required')
    vi.mocked(api.reorderSlaRules).mockRejectedValue(new Error('precondition'))

    await openPolicy()
    const before = vi.mocked(api.getSlaPolicy).mock.calls.length
    fireEvent.click(screen.getByLabelText('Move rule at priority 20 up'))

    expect(await screen.findByText(/the editor is out of date/i)).toBeInTheDocument()
    await waitFor(() =>
      expect(vi.mocked(api.getSlaPolicy).mock.calls.length).toBeGreaterThan(before),
    )
  })

  it('offers admin controls to org:manage users', async () => {
    render(<SlaPolicies />)
    expect(await screen.findByRole('button', { name: /new policy/i })).toBeInTheDocument()
    expect(await screen.findByText(/recalculation and backfill/i)).toBeInTheDocument()
  })

  it('shows read-only views without admin controls for other roles', async () => {
    signIn(['finding:read'])
    render(<SlaPolicies />)

    await screen.findByRole('button', { name: /Standard/ })
    expect(screen.queryByRole('button', { name: /new policy/i })).not.toBeInTheDocument()
    expect(screen.queryByText(/recalculation and backfill/i)).not.toBeInTheDocument()

    fireEvent.click(await screen.findByRole('button', { name: /Standard/ }))
    await screen.findByText('Draft rules')
    expect(screen.queryByRole('button', { name: /add rule/i })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /publish draft/i })).not.toBeInTheDocument()
  })
})
