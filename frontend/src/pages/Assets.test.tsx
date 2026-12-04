// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'

import { Assets } from './Assets'

vi.mock('../lib/api', () => ({
  api: {
    getAssets: vi.fn(),
  },
}))

vi.mock('../components/ui/Toaster', () => ({
  useToast: () => ({ addToast: vi.fn() }),
}))

import { api } from '../lib/api'

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('Assets status counts (Phase 4b.4)', () => {
  it('renders additive per-status counts while preserving the total', async () => {
    vi.mocked(api.getAssets).mockResolvedValue({
      total: 1,
      page: 1,
      page_size: 100,
      items: [
        {
          id: 1,
          name: 'example.com',
          criticality: 'prod',
          created_at: '2026-11-01T00:00:00Z',
          updated_at: '2026-11-01T00:00:00Z',
          domains_count: 1,
          findings_count: 5,
          findings_count_active: 2,
          findings_count_accepted_risk: 1,
          findings_count_resolved: 1,
          findings_count_false_positive: 1,
          open_ports: 3,
          risk_score: 7.5,
        },
      ],
    })

    render(
      <MemoryRouter>
        <Assets />
      </MemoryRouter>,
    )

    await screen.findByText('example.com')
    expect(
      await screen.findByText(/2 active · 1 accepted · 1 resolved · 1 false positive/),
    ).toBeInTheDocument()
    // Existing total semantics are preserved alongside the breakdown.
    expect(await screen.findByText('5')).toBeInTheDocument()
  })
})
