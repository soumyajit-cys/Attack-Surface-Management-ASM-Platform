import React, { useEffect, useRef } from 'react'
import * as d3 from 'd3'

interface GraphNode extends d3.SimulationNodeDatum {
  id: string
  type: string
  label: string
  data: Record<string, unknown>
}

interface GraphEdge {
  source: string
  target: string
  type: string
}

export interface AssetGraphData {
  asset_id: number
  nodes: GraphNode[]
  edges: GraphEdge[]
}

interface AssetGraphProps {
  data: AssetGraphData | null
  width?: number
  height?: number
}

const NODE_COLORS: Record<string, string> = {
  asset: '#2563eb',
  domain: '#7c3aed',
  subdomain: '#059669',
  port: '#dc2626',
  ssl: '#ea580c',
  finding: '#db2777',
}

/** Risk-bearing finding statuses get distinct node colors (Phase 4b.4). */
const FINDING_STATUS_COLORS: Record<string, string> = {
  open: '#dc2626',
  in_progress: '#f59e0b',
  accepted_risk: '#7c3aed',
}

const NODE_RADIUS: Record<string, number> = {
  asset: 20,
  domain: 16,
  subdomain: 14,
  port: 12,
  ssl: 12,
  finding: 10,
}

export const AssetGraph: React.FC<AssetGraphProps> = ({ data, width = 800, height = 600 }) => {
  const svgRef = useRef<SVGSVGElement>(null)

  useEffect(() => {
    if (!data || !svgRef.current) return

    const svg = d3.select(svgRef.current)
    svg.selectAll('*').remove()

    const { nodes, edges } = data

    const simulation: d3.Simulation<GraphNode, GraphEdge> = d3
      .forceSimulation<GraphNode>(nodes)
      .force(
        'link',
        d3
          .forceLink<GraphNode, GraphEdge>(edges)
          .id((d) => d.id)
          .distance(80),
      )
      .force('charge', d3.forceManyBody().strength(-300))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force(
        'collision',
        d3.forceCollide<GraphNode>().radius((d) => NODE_RADIUS[d.type] + 5),
      )
      .force('x', d3.forceX(width / 2).strength(0.05))
      .force('y', d3.forceY(height / 2).strength(0.05))

    const link = svg
      .append('g')
      .attr('stroke', '#9ca3af')
      .attr('stroke-opacity', 0.6)
      .selectAll('line')
      .data(edges)
      .join('line')
      .attr('stroke-width', 1.5)

    const node: d3.Selection<SVGGElement, GraphNode, SVGSVGElement, unknown> = svg
      .selectAll<SVGGElement, GraphNode>('g')
      .data(nodes)
      .join('g')
      .call(drag(simulation))

    node
      .append('circle')
      .attr('r', (d: GraphNode) => NODE_RADIUS[d.type])
      .attr('fill', (d: GraphNode) => {
        if (d.type === 'finding' && d.data.status) {
          return FINDING_STATUS_COLORS[String(d.data.status)] || NODE_COLORS.finding
        }
        return NODE_COLORS[d.type] || '#6b7280'
      })
      .attr('stroke', '#fff')
      .attr('stroke-width', 2)

    node
      .append('text')
      .attr('dy', (d: GraphNode) => NODE_RADIUS[d.type] + 14)
      .attr('text-anchor', 'middle')
      .attr('font-size', '10px')
      .attr('fill', '#374151')
      .text((d: GraphNode) => {
        if (d.type === 'finding' && d.data.status) {
          return `${d.label} [${String(d.data.status)}]`
        }
        return d.label
      })
      .style('pointer-events', 'none')

    node.append('title').text((d: GraphNode) => {
      return Object.entries(d.data)
        .map(([k, v]) => `${k}: ${v}`)
        .join('\n')
    })

    simulation.on('tick', () => {
      link
        .attr('x1', (d: d3.SimulationLinkDatum<GraphNode>) => (d.source as GraphNode).x ?? 0)
        .attr('y1', (d: d3.SimulationLinkDatum<GraphNode>) => (d.source as GraphNode).y ?? 0)
        .attr('x2', (d: d3.SimulationLinkDatum<GraphNode>) => (d.target as GraphNode).x ?? 0)
        .attr('y2', (d: d3.SimulationLinkDatum<GraphNode>) => (d.target as GraphNode).y ?? 0)

      node.attr('transform', (d: GraphNode) => `translate(${d.x ?? 0},${d.y ?? 0})`)
    })

    return () => {
      simulation.stop()
    }
  }, [data, width, height])

  function drag(simulation: d3.Simulation<GraphNode, GraphEdge>) {
    function dragstarted(event: d3.D3DragEvent<SVGGElement, GraphNode, GraphNode>) {
      if (!event.active) simulation.alphaTarget(0.3).restart()
      event.subject.fx = event.subject.x ?? 0
      event.subject.fy = event.subject.y ?? 0
    }

    function dragged(event: d3.D3DragEvent<SVGGElement, GraphNode, GraphNode>) {
      event.subject.fx = event.x
      event.subject.fy = event.y
    }

    function dragended(event: d3.D3DragEvent<SVGGElement, GraphNode, GraphNode>) {
      if (!event.active) simulation.alphaTarget(0)
      event.subject.fx = null
      event.subject.fy = null
    }

    return d3
      .drag<SVGGElement, GraphNode>()
      .on('start', dragstarted)
      .on('drag', dragged)
      .on('end', dragended)
  }

  if (!data) {
    return (
      <div className="flex items-center justify-center h-96 text-gray-500">
        No graph data available
      </div>
    )
  }

  return (
    <div className="relative">
      <svg
        ref={svgRef}
        width={width}
        height={height}
        role="img"
        aria-label="Network graph showing the asset, its domains, subdomains, ports, and SSL certificates"
        className="rounded-lg"
        style={{ background: '#f9fafb' }}
      />
      <div className="mt-4 flex flex-wrap gap-4 text-sm" aria-label="Graph legend">
        {Object.entries(NODE_COLORS).map(([type, color]) => (
          <span key={type} className="flex items-center gap-1">
            <span
              className="w-3 h-3 rounded-full"
              aria-hidden="true"
              style={{ backgroundColor: color }}
            />
            {type.charAt(0).toUpperCase() + type.slice(1)}
          </span>
        ))}
      </div>
      <div
        className="mt-2 flex flex-wrap gap-4 text-xs text-gray-600"
        aria-label="Finding status legend"
      >
        {Object.entries(FINDING_STATUS_COLORS).map(([status, color]) => (
          <span key={status} className="flex items-center gap-1">
            <span
              className="w-3 h-3 rounded-full"
              aria-hidden="true"
              style={{ backgroundColor: color }}
            />
            {status.replace('_', ' ')}
          </span>
        ))}
      </div>
    </div>
  )
}

export default AssetGraph
