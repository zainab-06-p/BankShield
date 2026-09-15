import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, RISK_COLORS, fmtBytes, fmtDate } from '../utils/api.js'
import UploadZone from '../components/UploadZone.jsx'
import Badge from '../components/Badge.jsx'

function Stat({ value, label, sub, color }) {
  return (
    <div className="card stat">
      <div className="value" style={color ? { color } : undefined}>{value}</div>
      <div className="label">{label}</div>
      {sub && <div className="sub">{sub}</div>}
    </div>
  )
}

export default function Dashboard() {
  const [overview, setOverview] = useState(null)
  const [recent, setRecent] = useState([])
  const [error, setError] = useState(null)

  async function load() {
    setError(null)
    const [ovRes, rcRes] = await Promise.allSettled([api.graphOverview(), api.search('', 10)])
    if (ovRes.status === 'fulfilled') setOverview(ovRes.value)
    if (rcRes.status === 'fulfilled') setRecent(rcRes.value.results || [])
    if (ovRes.status === 'rejected' && rcRes.status === 'rejected') {
      setError(rcRes.reason?.message || ovRes.reason?.message)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const riskDist = overview?.risk_distribution || []
  const maxRisk = Math.max(...riskDist.map((r) => r.count), 1)

  return (
    <div>
      <div className="hero">
        <div className="hero-eyebrow">Banking Malware · Threat Intelligence Platform</div>
        <h1>
          Analyze APKs. Detect <em>banking clones</em>.<br />
          Map the threat landscape.
        </h1>
        <p>
          BankShield runs a 9-stage forensic pipeline — static analysis, twin detection, VirusTotal
          reputation, ML scoring, GenAI narrative, a Neo4j knowledge graph and CERT-grade PDF
          reports — over every submission.
        </p>
        <div className="row">
          <Link to="/graph" className="btn btn-primary">
            Explore Knowledge Graph
          </Link>
          <Link to="/search" className="btn btn-ghost">
            Search Threats
          </Link>
        </div>
      </div>

      {error && (
        <div className="notice notice-warn mb">
          <span>⚠️</span>
          <span>Backend partly unreachable — {error}. Upload still works; results will stream once the pipeline runs.</span>
        </div>
      )}

      <div className="grid grid-2 mb">
        <div className="card">
          <div className="card-title">
            <span className="accent-bar" /> Submit an APK
          </div>
          <UploadZone
            onUploaded={(job) => {
              window.location.href = `/result/${job.job_id}`
            }}
          />
        </div>

        <div className="card">
          <div className="card-title">
            <span className="accent-bar" /> Risk Distribution
          </div>
          {riskDist.length ? (
            <div>
              {riskDist.map((r) => (
                <div className="prob-row" key={r.risk_class}>
                  <div className="prob-head">
                    <span className="cls" style={{ color: RISK_COLORS[r.risk_class] }}>
                      {r.risk_class}
                    </span>
                    <span className="pct">{r.count}</span>
                  </div>
                  <div className="prob-bar">
                    <div
                      className="prob-fill"
                      style={{ width: `${(r.count / maxRisk) * 100}%`, background: RISK_COLORS[r.risk_class] }}
                    />
                  </div>
                </div>
              ))}
              <div className="row between mt">
                <Stat value={overview?.total_apks ?? 0} label="APKs indexed" />
                <Stat value={overview?.total_campaigns ?? 0} label="Campaigns" />
                <Stat value={overview?.total_nodes ?? 0} label="Graph nodes" />
                <Stat value={overview?.c2_confirmed ?? 0} label="C2 confirmed" />
              </div>
            </div>
          ) : (
            <div className="empty">
              <div className="icon">🕸️</div>
              No analyses yet. Submit an APK to seed the knowledge graph.
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <span className="accent-bar" /> Recent Analyses
        </div>
        {recent.length ? (
          <table className="table">
            <thead>
              <tr>
                <th>Package</th>
                <th>Risk</th>
                <th>Confidence</th>
                <th>Graph</th>
                <th>Report</th>
                <th>Size</th>
                <th>Analyzed</th>
              </tr>
            </thead>
            <tbody>
              {recent.map((r) => (
                <tr key={r.job_id}>
                  <td className="mono">{r.package_name || r.file_name}</td>
                  <td>
                    <Badge status={r.risk_class} />
                  </td>
                  <td className="mono">{r.confidence ? (r.confidence * 100).toFixed(1) + '%' : '—'}</td>
                  <td>
                    <Link to={`/result/${r.job_id}?tab=graph`} className="text-sm">
                      {r.graph === 'COMPLETED' ? 'View' : r.graph || '—'}
                    </Link>
                  </td>
                  <td>
                    <Link to={`/result/${r.job_id}?tab=report`} className="text-sm">
                      Open
                    </Link>
                  </td>
                  <td className="mono">{fmtBytes(r.file_size_bytes)}</td>
                  <td className="mono">{fmtDate(r.completed_at || r.analyzed_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="empty">
            <div className="icon">📄</div>
            No prior submissions found.
          </div>
        )}
      </div>
    </div>
  )
}