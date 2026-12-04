// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'

import { Dashboard } from './Dashboard'

vi.mock('../lib/api', () => ({
  api: {
    getDashboard: vi.fn(),
    getScans: vi.fn().mockResolvedValue({ items: [] }),
    getRecentChanges: vi.fn().mockResolvedValue({ items: [] }),
  },
  getApiErrorMessage: vi.fn(() => 'load failed'),
}))

vi.mock('../components/ui/Toaster', () => ({
  useToast: () => ({ addToast: vi.fn() }),
}))

import { api } from '../lib/api'

// Recharts' ResponsiveContainer needs ResizeObserver in jsdom.
if (!('ResizeObserver' in globalThis)) {
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  )
}

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('Dashboard status breakdown (Phase 4b.4)', () => {
  it('shows all five statuses and separates accepted risk from false positive', async () => {
    vi.mocked(api.getDashboard).mockResolvedValue({
      assets: 2,
      findings: 5,
      critical: 1,
      high: 4,
      medium: 0,
      low: 0,
      info: 0,
      risk_bearing_findings: 3,
      actionable_findings: 2,
      total_findings_all_time: 5,
      findings_by_status: {
        open: 1,
        in_progress: 1,
        accepted_risk: 1,
        resolved: 1,
        false_positive: 1,
      },
    })

    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    )

    expect(await screen.findByText('Findings by Status')).toBeInTheDocument()
    expect(await screen.findByText('Open')).toBeInTheDocument()
    expect(await screen.findByText('In Progress')).toBeInTheDocument()
    expect(await screen.findByText('Accepted Risk')).toBeInTheDocument()
    expect(await screen.findByText('Resolved')).toBeInTheDocument()
    expect(await screen.findByText('False Positive')).toBeInTheDocument()
    expect(
      await screen.findByText(/3 risk-bearing · 2 actionable · 5 all time/),
    ).toBeInTheDocument()
  })
})
