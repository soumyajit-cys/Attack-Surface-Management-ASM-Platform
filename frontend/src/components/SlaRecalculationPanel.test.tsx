// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'

vi.mock('../lib/api', () => ({
  api: {
    startSlaRecalculation: vi.fn(),
    getSlaRecalculation: vi.fn(),
  },
  getApiErrorCode: vi.fn(),
  getApiErrorMessage: vi.fn(() => 'request failed'),
}))

import { SlaRecalculationPanel } from './SlaRecalculationPanel'
import { api, getApiErrorCode } from '../lib/api'
import type { SlaRecalculationRun } from '../lib/types'

function run(overrides: Partial<SlaRecalculationRun> = {}): SlaRecalculationRun {
  return {
    id: 'run-1',
    organization_id: 1,
    mode: 'backfill',
    status: 'pending',
    dry_run: true,
    asset_id: null,
    policy_id: null,
    cursor_finding_id: null,
    batch_size: 500,
    scanned: 0,
    would_set: 0,
    would_change: 0,
    would_baseline: 0,
    unchanged: 0,
    ineligible: 0,
    snapshot_severity_drift: 0,
    written: 0,
    baselined: 0,
    error_detail: null,
    requested_by: 1,
    requested_at: '2026-01-10T12:00:00Z',
    started_at: null,
    finished_at: null,
    ...overrides,
  }
}

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('SlaRecalculationPanel', () => {
  it('requires a completed preview before Run is enabled', () => {
    render(<SlaRecalculationPanel policies={[]} canManage pollIntervalMs={1} />)
    expect(screen.getByRole('button', { name: /preview/i })).toBeEnabled()
    expect(screen.getByRole('button', { name: /run/i })).toBeDisabled()
  })

  it('runs a preview, then enables and starts the real run', async () => {
    vi.mocked(api.startSlaRecalculation)
      .mockResolvedValueOnce(run())
      .mockResolvedValueOnce(run({ id: 'run-2', dry_run: false }))
    vi.mocked(api.getSlaRecalculation)
      .mockResolvedValueOnce(
        run({ status: 'completed', scanned: 10, would_set: 4, would_change: 2, would_baseline: 1 }),
      )
      .mockResolvedValueOnce(
        run({
          id: 'run-2',
          dry_run: false,
          status: 'completed',
          scanned: 10,
          written: 4,
          baselined: 1,
        }),
      )

    render(<SlaRecalculationPanel policies={[]} canManage pollIntervalMs={1} />)

    fireEvent.click(screen.getByRole('button', { name: /preview/i }))

    expect(await screen.findByText('Preview counts')).toBeInTheDocument()
    expect(await screen.findByText('Would set a deadline')).toBeInTheDocument()
    const runButton = screen.getByRole('button', { name: /run/i })
    await waitFor(() => expect(runButton).toBeEnabled())

    fireEvent.click(runButton)

    await waitFor(() =>
      expect(api.startSlaRecalculation).toHaveBeenLastCalledWith({
        mode: 'backfill',
        dry_run: false,
      }),
    )
    expect(await screen.findByText(/Run completed/)).toBeInTheDocument()
    expect(await screen.findByText('Deadlines written')).toBeInTheDocument()
  })

  it('shows an in-progress message on 409', async () => {
    vi.mocked(getApiErrorCode).mockReturnValue('sla_recalc_in_progress')
    vi.mocked(api.startSlaRecalculation).mockRejectedValue(new Error('conflict'))

    render(<SlaRecalculationPanel policies={[]} canManage pollIntervalMs={1} />)
    fireEvent.click(screen.getByRole('button', { name: /preview/i }))

    expect(
      await screen.findByText(/another sla recalculation is already running/i),
    ).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /run/i })).toBeDisabled()
  })

  it('is hidden for users without org:manage', () => {
    render(<SlaRecalculationPanel policies={[]} canManage={false} pollIntervalMs={1} />)
    expect(screen.queryByText(/recalculation and backfill/i)).not.toBeInTheDocument()
  })
})
