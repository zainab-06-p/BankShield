import { useCallback, useEffect, useRef, useState } from 'react'
import { api, fmtDate, shortHash } from '../utils/api.js'
import { buildLocalGraph } from '../utils/graphUtils.js'
import KnowledgeGraph from '../components/KnowledgeGraph.jsx'
import Badge from '../components/Badge.jsx'

export default function GraphExplorer() {
  const [overview, setOverview] = useState(null)
  const [graph, setGraph] = useState(null)
  const [campaigns, setCampaigns] = useState([])
  const [query, setQuery] = useState('')
  const [activeCampaign, setActiveCampaign] = useState(null)
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(false)
  const [selectedNode, setSelectedNode] = useState(null)
  const [neo4jAvailable, setNeo4jAvailable] = useState(null) // null=unknown, true, false

  async function loadOverview() {
    try {
      const res = await api.graphOverview()
      setOverview(res)
      setNeo4jAvailable(true)
    } catch (e) {
      // Neo4j is likely not configured — populate stats from MongoDB instead
      setNeo4jAvailable(false)
      try {
        const res = await api.search('', 100)
        const jobs = res.results || []
        setOverview({
          total_apks: jobs.length,
          total_nodes: jobs.length,
          total_campaigns: 0,
          relationships: 0,
          node_counts: [{ type: 'APK', count: jobs.length }],
          recent_apks: jobs.slice(0, 12).map((j) => ({
            sha256: j.sha256,
            package_name: j.package_name,
            risk_class: j.risk_class,
            file_name: j.file_name,
          })),
        })
      } catch {
        /* search also failed — nothing to show */
      }
    }
  }

  async function loadCampaigns() {
    try {
      const res = await api.graphCampaigns()
      setCampaigns(res.campaigns || [])
    } catch (e) {
      /* Neo4j unavailable — no campaign data */
    }
  }

  useEffect(() => {
    loadOverview()
    loadCampaigns()
  }, [])

  const search = useCallback(
    async (e) => {
      e?.preventDefault()
      if (!query.trim()) return
      setLoading(true)
      setError(null)
      try {
        const res = await api.graphSearch(query)
        if (res.apk_subgraph) {
          setGraph(res.apk_subgraph)
        } else {
          setGraph({ nodes: res.nodes || [], links: res.links || [], root: null })
        }
        setActiveCampaign(null)
      } catch (err) {
        // Neo4j search failed — fall back to MongoDB text search + local graph build
        try {
          const res = await api.search(query, 20)
          const jobs = res.results || []
          if (jobs.length === 0) {
            setError(`No results for "${query}"`)
          } else {
            // Build a combined graph from all matching job reports
            const allNodes = new Map()
            const allLinks = []
            const seenLinks = new Set()
            for (const job of jobs.slice(0, 10)) {
              try {
                const report = await api.getReport(job.job_id)
                const g = buildLocalGraph(report)
                if (!g) continue
                g.nodes.forEach((n) => allNodes.set(n.id, n))
                g.links.forEach((l) => {
                  const key = `${l.source}->${l.target}`
                  if (!seenLinks.has(key)) {
                    seenLinks.add(key)
                    allLinks.push(l)
                  }
                })
              } catch { /* skip failed reports */ }
            }
            setGraph({ nodes: [...allNodes.values()], links: allLinks, root: null, _source: 'local' })
          }
          setActiveCampaign(null)
        } catch (e2) {
          setError(err.message)
        }
      } finally {
        setLoading(false)
      }
    },
    [query],
  )

  async function selectCampaign(name) {
    setLoading(true)
    setError(null)
    setActiveCampaign(name)
    try {
      const res = await api.graphCampaign(name)
      setGraph(res.subgraph || { nodes: [], links: [] })
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  async function loadAll() {
    setLoading(true)
    setError(null)
    setActiveCampaign(null)
    try {
      const res = await api.search('', 50)
      const jobs = res.results || []
      const allNodes = new Map()
      const allLinks = []
      const seenLinks = new Set()

      if (neo4jAvailable) {
        // Neo4j path: fetch subgraphs from the graph API
        const shaList = jobs.map((j) => j.sha256).filter(Boolean).slice(0, 30)
        const graphs = await Promise.allSettled(shaList.map((s) => api.graphApk(s)))
        graphs.forEach((g) => {
          if (g.status !== 'fulfilled' || !g.value) return
          g.value.nodes?.forEach((n) => allNodes.set(n.id, n))
          g.value.links?.forEach((l) => allLinks.push({ ...l }))
        })
      } else {
        // Local path: fetch reports and build graphs client-side
        for (const job of jobs.slice(0, 30)) {
          try {
            const report = await api.getReport(job.job_id)
            const g = buildLocalGraph(report)
            if (!g) continue
            g.nodes.forEach((n) => allNodes.set(n.id, n))
            g.links.forEach((l) => {
              const key = `${l.source}->${l.target}`
              if (!seenLinks.has(key)) {
                seenLinks.add(key)
                allLinks.push(l)
              }
            })
          } catch { /* skip */ }
        }
      }

      setGraph({
        nodes: [...allNodes.values()],
        links: allLinks,
        root: null,
        _source: neo4jAvailable ? 'neo4j' : 'local',
      })
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  const nodeCounts = overview?.node_counts || []

  return (
    <div>
      {/* Neo4j unavailable banner */}
      {neo4jAvailable === false && (
        <div className="notice notice-info mb">
          <span>ℹ️</span>
          <span>
            <b>Neo4j not configured</b> — Graph Explorer is running in <b>local mode</b>.
            Stats are from MongoDB. Campaign linking and cross-APK intelligence require Neo4j.
            Set <span className="mono">NEO4J_URI</span> and{' '}
            <span className="mono">NEO4J_PASSWORD</span> in{' '}
            <span className="mono">.env</span> to enable full graph intelligence.
          </span>
        </div>
      )}
      {error && (
        <div className="notice notice-error mb">
          <span>⚠️</span>
          <span>{error}</span>
        </div>
      )}

      {/* Stats */}
      <div className="grid grid-4 mb">
        {[
          { v: overview?.total_nodes ?? '—', l: 'Total Nodes' },
          { v: overview?.total_apks ?? '—', l: 'APKs Indexed' },
          { v: overview?.total_campaigns ?? '—', l: 'Campaigns' },
          { v: overview?.relationships ?? '—', l: 'Relationships' },
        ].map((s) => (
          <div className="card stat" key={s.l}>
            <div className="value" style={{ fontSize: 22 }}>{s.v}</div>
            <div className="label">{s.l}</div>
          </div>
        ))}
      </div>

      <div className="grid grid-3 mb">
        {/* Sidebar */}
        <div className="card" style={{ gridColumn: '1 / -1' }}>
          <div className="row between mb">
            <div className="card-title" style={{ marginBottom: 0 }}>
              <span className="accent-bar" /> Campaigns
            </div>
            <button className="btn btn-ghost" onClick={loadAll} disabled={loading}>
              {loading ? <span className="spin" /> : 'Load all APKs'}
            </button>
          </div>
          {campaigns.length ? (
            <div className="row" style={{ flexWrap: 'wrap', gap: 8 }}>
              {campaigns.map((c) => (
                <button
                  key={c.campaign_name}
                  className={`btn ${activeCampaign === c.campaign_name ? 'btn-primary' : 'btn-ghost'}`}
                  style={{ fontSize: 12 }}
                  onClick={() => selectCampaign(c.campaign_name)}
                >
                  {c.campaign_name} <span className="faint" style={{ marginLeft: 4 }}>({c.apk_count})</span>
                </button>
              ))}
            </div>
          ) : (
            <div className="text-sm faint">No campaigns linked yet.</div>
          )}
        </div>

        <div className="card" style={{ gridColumn: '1 / -1' }}>
          <div className="card-title">
            <span className="accent-bar" /> Node Types
          </div>
          {nodeCounts.length ? (
            <div className="row" style={{ flexWrap: 'wrap', gap: 10 }}>
              {nodeCounts.map((n) => (
                <span className="chip" key={n.type} style={{ padding: '8px 14px', fontSize: 12 }}>
                  {n.type}: <b>{n.count}</b>
                </span>
              ))}
            </div>
          ) : (
            <div className="text-sm faint">No node type breakdown.</div>
          )}
        </div>
      </div>

      {/* Search */}
      <div className="card mb">
        <div className="card-title">
          <span className="accent-bar" /> Graph Search
        </div>
        <form className="row" onSubmit={search}>
          <input
            type="text"
            className="search-input"
            placeholder="Search by package, certificate, C2 host, campaign…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <button className="btn btn-primary" type="submit" disabled={loading || !query.trim()}>
            {loading ? <span className="spin" /> : 'Search'}
          </button>
        </form>
        <div className="text-sm faint mt">
          Tip: search a bank name (e.g. “SBI”, “HDFC”) to find cloned samples, or a C2 hostname to trace infrastructure.
        </div>
      </div>

      {/* Graph */}
      <div className="card">
        <div className="card-title">
          <span className="accent-bar" />
          {activeCampaign ? `Campaign: ${activeCampaign}` : 'Threat Graph'}
        </div>
        {graph ? (
          <>
            <KnowledgeGraph data={graph} height={620} onSelect={(n) => setSelectedNode(n)} />
            {selectedNode && (
              <div className="card mt" style={{ background: 'var(--bg-soft)' }}>
                <div className="row between">
                  <div className="text-lg">{selectedNode.type}</div>
                  <button className="btn btn-ghost" onClick={() => setSelectedNode(null)}>Close</button>
                </div>
                <dl className="kv mt">
                  {Object.entries(selectedNode)
                    .filter(([k]) => !['id', '_index', 'label', 'type', 'analysis_date'].includes(k))
                    .slice(0, 12)
                    .map(([k, v]) => (
                      <Dl key={k} k={k} v={v} />
                    ))}
                </dl>
              </div>
            )}
          </>
        ) : (
          <div className="empty">
            <div className="icon">🕸️</div>
            <div style={{ marginBottom: 8 }}>
              Load a campaign above, run a search, or load all APKs to render the force graph.
            </div>
            {overview?.total_apks === 0 && (
              <div className="faint">No analyses exist yet — upload an APK from the dashboard to seed the graph.</div>
            )}
          </div>
        )}
      </div>
    </div>
  )
}

function Dl({ k, v }) {
  let display
  if (typeof v === 'boolean') display = String(v)
  else if (v === null || v === undefined) display = '—'
  else if (k === 'valid_from' || k === 'valid_to') display = fmtDate(v)
  else display = String(v)
  return (
    <>
      <dt>{k}</dt>
      <dd>{display}</dd>
    </>
  )
}