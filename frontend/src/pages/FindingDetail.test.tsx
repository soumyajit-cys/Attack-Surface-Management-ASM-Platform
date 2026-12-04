// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'

import { FindingDetail } from './FindingDetail'

vi.mock('../lib/api', () => ({
  api: {
    getFinding: vi.fn(),
  },
  getApiErrorMessage: vi.fn(() => 'load failed'),
}))

vi.mock('../components/ui/Toaster', () => ({
  useToast: () => ({ addToast: vi.fn() }),
}))

import { api } from '../lib/api'

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

function renderDetail() {
  return render(
    <MemoryRouter initialEntries={['/findings/1']}>
      <Routes>
        <Route path="/findings/:id" element={<FindingDetail />} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('FindingDetail workflow fields (Phase 4b.4)', () => {
  it('renders status, assignee, version and lifecycle timestamps', async () => {
    vi.mocked(api.getFinding).mockResolvedValue({
      id: 1,
      asset_id: 1,
      asset_name: 'example.com',
      title: 'Accepted finding',
      severity: 'high',
      category: 'headers',
      description: 'A finding',
      recommendation: 'Fix it',
      created_at: '2026-11-01T00:00:00Z',
      status: 'accepted_risk',
      assigned_to: 7,
      version: 3,
      first_seen_at: '2026-11-01T00:00:00Z',
      last_seen_at: '2026-11-05T00:00:00Z',
      resolved_at: null,
    })

    renderDetail()

    await screen.findByText('Accepted finding')
    // Status appears in the header and the details grid.
    expect((await screen.findAllByText('Accepted Risk')).length).toBeGreaterThan(0)
    expect(await screen.findByText('User #7')).toBeInTheDocument()
    expect(await screen.findByText('3')).toBeInTheDocument()
    expect(await screen.findByText('First Seen')).toBeInTheDocument()
    expect(await screen.findByText('Last Seen')).toBeInTheDocument()
    expect(await screen.findByText('Resolved At')).toBeInTheDocument()
  })

  it('shows unassigned when no assignee is set', async () => {
    vi.mocked(api.getFinding).mockResolvedValue({
      id: 1,
      asset_id: 1,
      asset_name: 'example.com',
      title: 'Unassigned finding',
      severity: 'low',
      category: 'headers',
      description: 'A finding',
      recommendation: 'Fix it',
      created_at: '2026-11-01T00:00:00Z',
      status: 'open',
      assigned_to: null,
      version: 1,
    })

    renderDetail()

    await screen.findByText('Unassigned finding')
    expect(await screen.findByText('Unassigned')).toBeInTheDocument()
  })
})
