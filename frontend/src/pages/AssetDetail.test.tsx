// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'

vi.mock('../lib/api', () => ({
  api: {
    getAsset: vi.fn(),
    getAssetGraph: vi.fn(),
    listSlaPolicies: vi.fn(),
    assignAssetSlaPolicy: vi.fn(),
    unassignAssetSlaPolicy: vi.fn(),
  },
  getApiErrorMessage: vi.fn(() => 'load failed'),
}))

vi.mock('../contexts/AuthContext', () => ({
  useAuth: vi.fn(),
}))

vi.mock('../components/ui/Toaster', () => ({
  useToast: () => ({ addToast: vi.fn() }),
}))

vi.mock('../AssetGraph', () => ({
  AssetGraph: () => null,
}))

import { AssetDetail } from './AssetDetail'
import { api } from '../lib/api'
import { useAuth } from '../contexts/AuthContext'
import type { AssetDetailData, SlaPolicy } from '../lib/types'

const asset: AssetDetailData = {
  id: 5,
  name: 'example.com',
  criticality: 'prod',
  exposure: 'public',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-02T00:00:00Z',
  risk_score: 7,
  domains_count: 0,
  findings_count: 0,
  open_ports: 0,
  domains: [],
  sla_policy: {
    policy_id: 9,
    name: 'Assigned Policy',
    version_number: 2,
    source: 'asset_assignment',
  },
  sla_assignment_policy_id: 9,
}

const policy = (overrides: Partial<SlaPolicy>): SlaPolicy => ({
  id: 9,
  organization_id: 1,
  name: 'Assigned Policy',
  description: null,
  active_version_id: 2,
  archived_at: null,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
  is_default: false,
  archived: false,
  active_version_number: 2,
  has_draft: false,
  assignment_count: 1,
  ...overrides,
})

function signIn(permissions: string[]) {
  vi.mocked(useAuth).mockReturnValue({
    user: { id: 1, username: 'u', role: 'admin', permissions } as never,
  } as never)
}

function renderDetail() {
  return render(
    <MemoryRouter initialEntries={['/assets/5']}>
      <Routes>
        <Route path="/assets/:id" element={<AssetDetail />} />
      </Routes>
    </MemoryRouter>,
  )
}

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('AssetDetail SLA card', () => {
  it('shows the effective policy and its source for read-only users', async () => {
    signIn(['finding:read'])
    vi.mocked(api.getAsset).mockResolvedValue(asset)
    vi.mocked(api.getAssetGraph).mockResolvedValue({ nodes: [], links: [] } as never)

    renderDetail()

    expect(await screen.findByText('SLA policy')).toBeInTheDocument()
    expect(await screen.findByText('Assigned Policy')).toBeInTheDocument()
    expect(await screen.findByText(/a policy assigned directly to this asset/i)).toBeInTheDocument()
    expect(screen.queryByLabelText('Assign a policy')).not.toBeInTheDocument()
  })

  it('offers only non-archived, active policies to admins', async () => {
    signIn(['org:manage'])
    vi.mocked(api.getAsset).mockResolvedValue(asset)
    vi.mocked(api.getAssetGraph).mockResolvedValue({ nodes: [], links: [] } as never)
    vi.mocked(api.listSlaPolicies).mockResolvedValue([
      policy({ id: 9, name: 'Assigned Policy' }),
      policy({ id: 10, name: 'Archived Policy', archived: true }),
      policy({ id: 11, name: 'Draft Only', active_version_number: null }),
    ])

    renderDetail()

    const select = await screen.findByLabelText('Assign a policy')
    expect(select).toBeInTheDocument()
    expect(await screen.findByRole('option', { name: /Assigned Policy/ })).toBeInTheDocument()
    expect(screen.queryByRole('option', { name: /Archived Policy/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('option', { name: /Draft Only/ })).not.toBeInTheDocument()
  })
})
