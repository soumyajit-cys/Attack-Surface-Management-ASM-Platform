// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'

import { FindingDetail } from './FindingDetail'

vi.mock('../lib/api', () => ({
  api: {
    getFinding: vi.fn(),
    getFindingTimeline: vi.fn(),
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

  it('renders the SLA panel and defensive sla_change timeline entries', async () => {
    vi.mocked(api.getFinding).mockResolvedValue({
      id: 1,
      asset_id: 1,
      asset_name: 'example.com',
      title: 'SLA finding',
      severity: 'high',
      category: 'tls',
      description: 'A finding',
      recommendation: 'Fix it',
      created_at: '2026-11-01T00:00:00Z',
      status: 'open',
      assigned_to: 7,
      version: 1,
      due_date: '2026-01-12T12:00:00Z',
      sla_evaluated_at: '2026-01-01T00:00:00Z',
      sla_policy_id: 1,
      sla_state: 'due_soon',
      sla: {
        matched: true,
        policy_version_number: 3,
        rule_priority: 10,
        duration_days: 14,
        anchor: '2025-12-29T12:00:00Z',
        anchor_source: 'first_seen_at',
        resolution_source: 'org_default',
        due_at: '2026-01-12T12:00:00Z',
        policy_name: 'Standard',
      },
    })
    vi.mocked(api.getFindingTimeline).mockResolvedValue({
      total: 2,
      page: 1,
      page_size: 50,
      items: [
        {
          id: 1,
          finding_id: 1,
          event_type: 'sla_change',
          user_id: 7,
          old_value: null,
          new_value: null,
          comment: JSON.stringify({
            reason: 'reopen',
            old_due_date: null,
            new_due_date: '2026-01-12T12:00:00Z',
            old_sla_policy_version_id: 2,
            new_sla_policy_version_id: 3,
          }),
          created_at: '2026-01-01T00:00:00Z',
        },
        {
          id: 2,
          finding_id: 1,
          event_type: 'sla_change',
          user_id: 7,
          old_value: null,
          new_value: null,
          comment: 'hand-edited raw note',
          created_at: '2026-01-02T00:00:00Z',
        },
      ],
    })

    renderDetail()

    expect(await screen.findByText('SLA')).toBeInTheDocument()
    expect(await screen.findByText('Standard v3')).toBeInTheDocument()
    expect(await screen.findByText('Reason: Reopen.')).toBeInTheDocument()
    expect(await screen.findByText('hand-edited raw note')).toBeInTheDocument()
    expect(await screen.findByText('Due soon')).toBeInTheDocument()
  })
})
