// @vitest-environment jsdom
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, render } from '@testing-library/react'

import { AssetGraph, type AssetGraphData } from './AssetGraph'

afterEach(cleanup)

const data: AssetGraphData = {
  asset_id: 1,
  nodes: [
    { id: 'asset-1', type: 'asset', label: 'example.com', data: { id: 1 } },
    {
      id: 'finding-1',
      type: 'finding',
      label: 'Open finding',
      data: { id: 1, status: 'open', severity: 'high' },
    },
    {
      id: 'finding-2',
      type: 'finding',
      label: 'Accepted finding',
      data: { id: 2, status: 'accepted_risk', severity: 'high' },
    },
  ],
  edges: [
    { source: 'asset-1', target: 'finding-1', type: 'has_finding' },
    { source: 'asset-1', target: 'finding-2', type: 'has_finding' },
  ],
}

describe('AssetGraph finding status (Phase 4b.4)', () => {
  it('renders finding status on nodes and in the legend', () => {
    render(<AssetGraph data={data} width={400} height={300} />)

    const text = document.body.textContent ?? ''
    expect(text).toContain('Open finding [open]')
    expect(text).toContain('Accepted finding [accepted_risk]')
    expect(text).toContain('accepted risk')
  })

  it('shows an empty state without data', () => {
    render(<AssetGraph data={null} />)
    expect(document.body.textContent).toContain('No graph data available')
  })
})
