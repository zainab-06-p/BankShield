import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, RISK_COLORS, fmtBytes, fmtDate, fmtRiskScore } from '../utils/api.js'
import UploadZone from '../components/UploadZone.jsx'
import Badge from '../components/Badge.jsx'

export default function Analyze() {
  const navigate = useNavigate()
  const [overview, setOverview] = useState(null)
  const [recent, setRecent] = useState([])
  const [error, setError] = useState(null)

  useEffect(() => {
    Promise.allSettled([api.graphOverview(), api.search('', 10)]).then(([overviewResult, recentResult]) => {
      if (overviewResult.status === 'fulfilled') setOverview(overviewResult.value)
      if (recentResult.status === 'fulfilled') setRecent(recentResult.value.results || [])
      if (overviewResult.status === 'rejected' && recentResult.status === 'rejected') setError(recentResult.reason?.message || overviewResult.reason?.message)
    })
  }, [])

  const risks = overview?.risk_distribution || []
  const maxRisk = Math.max(...risks.map((item) => item.count), 1)
  return <div className="analyze-page">
    <div className="page-heading"><div className="eyebrow">SECURE INTAKE · FORENSIC ANALYSIS</div><h1>Analyze an APK</h1><p>Submit an Android package for a full BankShield threat assessment. Each file is fingerprinted, scanned, scored, and mapped into the intelligence graph.</p></div>
    {error && <div className="notice notice-warn mb">Backend partly unreachable — {error}. Upload still works; results will appear as the pipeline runs.</div>}
    <section className="analyze-layout">
      <div className="card analyze-upload"><div className="card-title"><span className="accent-bar"/>Submit for analysis</div><p className="upload-intro">Choose <b>Upload File</b> to select or drop an APK, or choose <b>Paste Link</b> to submit a direct APK URL. Your result page opens automatically after submission.</p><UploadZone onUploaded={(job) => navigate(`/result/${job.job_id}`)}/><div className="upload-assurance"><span>SHA-256 fingerprinting</span><span>9-stage pipeline</span><span>Private analysis</span></div></div>
      <aside className="analyze-side">
        <div className="card"><div className="card-title"><span className="accent-bar"/>Current intelligence</div><div className="analysis-stats"><div><strong>{overview?.total_apks ?? '—'}</strong><span>APKs indexed</span></div><div><strong>{overview?.total_campaigns ?? '—'}</strong><span>Campaigns tracked</span></div><div><strong>{overview?.total_nodes ?? '—'}</strong><span>Graph entities</span></div></div></div>
        <div className="card"><div className="card-title"><span className="accent-bar"/>Risk distribution</div>{risks.length ? risks.map((risk) => <div className="prob-row" key={risk.risk_class}><div className="prob-head"><span className="cls" style={{color:RISK_COLORS[risk.risk_class]}}>{risk.risk_class}</span><span className="pct">{risk.count}</span></div><div className="prob-bar"><div className="prob-fill" style={{width:`${risk.count / maxRisk * 100}%`,background:RISK_COLORS[risk.risk_class]}}/></div></div>) : <p className="muted">Risk summaries will appear when analyses are available.</p>}</div>
      </aside>
    </section>
    <section className="card recent-card"><div className="row between"><div className="card-title"><span className="accent-bar"/>Recent analyses</div><Link to="/search" className="feature-link">Explore all APKs ↗</Link></div>{recent.length ? <div className="table-scroll"><table className="table"><thead><tr><th>Package</th><th>Risk</th><th>Score</th><th>Graph</th><th>Report</th><th>Size</th><th>Analyzed</th></tr></thead><tbody>{recent.map((row) => <tr key={row.job_id}><td className="mono">{row.package_name || row.file_name}</td><td><Badge status={row.risk_class}/></td><td className="mono">{fmtRiskScore(row)}</td><td><Link to={`/result/${row.job_id}?tab=graph`}>{row.graph === 'COMPLETED' ? 'View' : row.graph || '—'}</Link></td><td><Link to={`/result/${row.job_id}?tab=report`}>Open</Link></td><td className="mono">{fmtBytes(row.file_size_bytes)}</td><td className="mono">{fmtDate(row.completed_at || row.analyzed_at)}</td></tr>)}</tbody></table></div> : <div className="empty">No prior submissions found.</div>}</section>
  </div>
}
