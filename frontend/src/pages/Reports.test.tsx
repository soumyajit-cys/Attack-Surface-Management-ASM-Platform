// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'

import { Reports } from './Reports'

vi.mock('../lib/api', () => ({
  api: {
    exportFindingsCsv: vi.fn(),
    exportAssetsCsv: vi.fn(),
    exportScansCsv: vi.fn(),
    exportDomainsCsv: vi.fn(),
    exportAllCsv: vi.fn(),
    getExecutiveSummaryPdf: vi.fn(),
  },
  getApiErrorMessage: vi.fn(() => 'export failed'),
}))

vi.mock('../components/ui/Toaster', () => ({
  useToast: () => ({ addToast: vi.fn() }),
}))

import { api } from '../lib/api'

beforeEach(() => {
  vi.mocked(api.exportFindingsCsv).mockResolvedValue(new Blob(['a,b']))
  Object.defineProperty(URL, 'createObjectURL', {
    configurable: true,
    value: vi.fn(() => 'blob:test'),
  })
  Object.defineProperty(URL, 'revokeObjectURL', {
    configurable: true,
    value: vi.fn(),
  })
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
})

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
  vi.restoreAllMocks()
})

describe('Reports status filter (Phase 4b.4)', () => {
  it('passes selected statuses to the findings CSV export', async () => {
    render(<Reports />)

    fireEvent.click(screen.getByLabelText('Resolved'))
    fireEvent.click(screen.getByLabelText('Accepted Risk'))

    const exportButtons = screen.getAllByRole('button', { name: /Export/ })
    fireEvent.click(exportButtons[0])

    await waitFor(() => {
      expect(api.exportFindingsCsv).toHaveBeenCalledWith(
        expect.objectContaining({ status: ['resolved', 'accepted_risk'] }),
      )
    })
  })

  it('exports all statuses when no status is selected', async () => {
    render(<Reports />)

    const exportButtons = screen.getAllByRole('button', { name: /Export/ })
    fireEvent.click(exportButtons[0])

    await waitFor(() => {
      expect(api.exportFindingsCsv).toHaveBeenCalledWith(
        expect.objectContaining({ status: undefined }),
      )
    })
  })
})
