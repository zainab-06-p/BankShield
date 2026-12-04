import { useEffect, useRef, useState } from 'react'
import * as d3 from 'd3'

const NODE_STYLES = {
  APK: { color: '#38bdf8', r: 16 },
  Certificate: { color: '#a78bfa', r: 12 },
  C2Server: { color: '#f472b6', r: 12 },
  Bank: { color: '#fbbf24', r: 14 },
  Campaign: { color: '#fb7185', r: 18 },
  IP: { color: '#34d399', r: 10 },
}

function shortLabel(n) {
  if (n.type === 'APK') return n.package_name || 'APK'
  if (n.type === 'Certificate') return (n.subject_cn || n.subject_org || 'Cert').slice(0, 22)
  if (n.type === 'Bank') return n.bank_name || 'Bank'
  if (n.type === 'Campaign') return (n.campaign_name || 'Campaign').slice(0, 22)
  if (n.type === 'C2Server') return (n.hostname || n.ip_address || 'C2').slice(0, 22)
  if (n.type === 'IP') return n.ip_address || 'IP'
  return (n.label || n.type || 'node').slice(0, 22)
}

function tipBody(n) {
  const rows = []
  if (n.package_name) rows.push(['Package', n.package_name])
  if (n.sha256) rows.push(['SHA-256', `${n.sha256.slice(0, 16)}…`])
  if (n.risk_class) rows.push(['Risk', n.risk_class])
  if (n.method === 'rule_based') {
    if (n.score != null) rows.push(['Risk points', `${Number(n.score).toFixed(1)} / 100`])
  } else if (n.confidence) {
    rows.push(['Confidence', (n.confidence * 100).toFixed(1) + '%'])
  }
  if (n.hostname) rows.push(['Host', n.hostname])
  if (n.ip_address) rows.push(['IP', n.ip_address])
  if (n.port) rows.push(['Port', n.port])
  if (n.subject_cn) rows.push(['CN', n.subject_cn])
  if (n.subject_org) rows.push(['Org', n.subject_org])
  if (n.valid_from) rows.push(['Valid from', n.valid_from.slice(0, 10)])
  if (n.valid_to) rows.push(['Valid to', n.valid_to.slice(0, 10)])
  if (n.bank_name) rows.push(['Bank', n.bank_name])
  if (n.target_country) rows.push(['Country', n.target_country])
  if (n.campaign_name) rows.push(['Campaign', n.campaign_name])
  if (n.active) rows.push(['Active', String(n.active)])
  return rows
}

export default function KnowledgeGraph({ data, height = 560, onSelect }) {
  const containerRef = useRef(null)
  const svgRef = useRef(null)
  const [selected, setSelected] = useState(null)
  const [tooltip, setTooltip] = useState(null)
  const [tipPos, setTipPos] = useState({ x: 0, y: 0 })

  useEffect(() => {
    const svg = d3.select(svgRef.current)
    svg.selectAll('*').remove()

    const width = containerRef.current.clientWidth
    const nodes = (data?.nodes || []).map((n, i) => ({ ...n, _index: i }))
    const links = (data?.links || []).map((l) => ({ ...l }))

    if (nodes.length === 0) return

    const byId = new Map(nodes.map((n) => [n.id, n]))
    const linkObjs = links
      .map((l) => {
        const s = byId.get(l.source) || byId.get(l.source_id)
        const t = byId.get(l.target) || byId.get(l.target_id)
        if (!s || !t) return null
        return { source: s, target: t, type: l.type }
      })
      .filter(Boolean)

    const sim = d3
      .forceSimulation(nodes)
      .force('link', d3.forceLink(linkObjs).id((d) => d.id).distance(110).strength(0.55))
      .force('charge', d3.forceManyBody().strength(-320))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force('collide', d3.forceCollide().radius((d) => (NODE_STYLES[d.type]?.r || 10) + 14))
      .force('x', d3.forceX(width / 2).strength(0.06))
      .force('y', d3.forceY(height / 2).strength(0.06))

    const zoom = d3.zoom().scaleExtent([0.25, 4]).on('zoom', (ev) => g.attr('transform', ev.transform))
    svg.call(zoom)

    const g = svg.append('g')
    svg
      .append('rect')
      .attr('width', width)
      .attr('height', height)
      .attr('fill', 'transparent')
      .lower()

    const linkG = g.append('g').selectAll('line').data(linkObjs).join('line')
    linkG
      .attr('stroke', '#2a3c5c')
      .attr('stroke-width', 1.3)
      .attr('stroke-opacity', 0.7)

    const linkLabel = g
      .append('g')
      .selectAll('text')
      .data(linkObjs)
      .join('text')
      .attr('text-anchor', 'middle')
      .attr('font-size', 9)
      .attr('fill', '#5d7194')
      .attr('font-family', 'var(--mono)')
      .text((d) => d.type || '')

    const nodeG = g
      .append('g')
      .selectAll('g')
      .data(nodes)
      .join('g')
      .attr('cursor', 'pointer')

    nodeG
      .append('circle')
      .attr('r', (d) => NODE_STYLES[d.type]?.r || 10)
      .attr('fill', (d) => NODE_STYLES[d.type]?.color || '#64748b')
      .attr('fill-opacity', 0.9)
      .attr('stroke', '#0b1220')
      .attr('stroke-width', 2)
      .attr('filter', (d) => (d.risk_class === 'CRITICAL' || d.risk_class === 'HIGH' ? `drop-shadow(0 0 6px ${NODE_STYLES[d.type]?.color || '#fff'}88)` : null))

    nodeG
      .append('text')
      .attr('dy', (d) => (NODE_STYLES[d.type]?.r || 10) + 14)
      .attr('text-anchor', 'middle')
      .attr('font-size', 10)
      .attr('font-family', 'var(--mono)')
      .attr('fill', '#c7d5ea')
      .text(shortLabel)

    nodeG
      .on('click', (ev, d) => {
        ev.stopPropagation()
        setSelected(d)
        if (onSelect) onSelect(d)
      })
      .on('mouseover', (ev, d) => {
        setTooltip(d)
        const rect = containerRef.current.getBoundingClientRect()
        setTipPos({ x: ev.clientX - rect.left + 14, y: ev.clientY - rect.top + 14 })
      })
      .on('mousemove', (ev) => {
        const rect = containerRef.current.getBoundingClientRect()
        setTipPos({ x: ev.clientX - rect.left + 14, y: ev.clientY - rect.top + 14 })
      })
      .on('mouseout', () => setTooltip(null))

    svg.on('click', () => setSelected(null))

    sim.on('tick', () => {
      linkG
        .attr('x1', (d) => d.source.x)
        .attr('y1', (d) => d.source.y)
        .attr('x2', (d) => d.target.x)
        .attr('y2', (d) => d.target.y)
      linkLabel
        .attr('x', (d) => (d.source.x + d.target.x) / 2)
        .attr('y', (d) => (d.source.y + d.target.y) / 2 - 4)
      nodeG.attr('transform', (d) => `translate(${d.x},${d.y})`)
    })

    return () => {
      sim.stop()
    }
  }, [data, height])

  return (
    <div className="graph-shell">
      <div className="graph-canvas" ref={containerRef} style={{ height }}>
        <svg ref={svgRef} />
        {selected && (
          <div
            className="graph-tip"
            style={{ left: 16, top: 16, position: 'absolute', pointerEvents: 'auto' }}
          >
            <div className="tip-title">
              <span
                className="legend-dot"
                style={{ background: NODE_STYLES[selected.type]?.color || '#64748b' }}
              />
              {selected.type}
            </div>
            {tipBody(selected).map(([k, v]) => (
              <div className="tip-row" key={k}>
                {k}: <b>{v}</b>
              </div>
            ))}
            <div className="tip-row" style={{ marginTop: 6, color: 'var(--text-faint)' }}>
              {selected.id.slice(0, 18)}…
            </div>
          </div>
        )}
        {tooltip && selected?.id !== tooltip.id && (
          <div className="graph-tip" style={{ left: tipPos.x, top: tipPos.y }}>
            <div className="tip-title">
              <span
                className="legend-dot"
                style={{ background: NODE_STYLES[tooltip.type]?.color || '#64748b' }}
              />
              {tooltip.type}
            </div>
            {tipBody(tooltip)
              .slice(0, 6)
              .map(([k, v]) => (
                <div className="tip-row" key={k}>
                  {k}: <b>{v}</b>
                </div>
              ))}
          </div>
        )}
      </div>
      <div className="graph-legend">
        {Object.entries(NODE_STYLES).map(([t, s]) => (
          <span key={t}>
            <span className="legend-dot" style={{ background: s.color }} />
            {t}
          </span>
        ))}
        <span style={{ marginLeft: 'auto' }}>{`${data?.nodes?.length || 0} nodes · ${data?.links?.length || 0} edges`}</span>
      </div>
    </div>
  )
}