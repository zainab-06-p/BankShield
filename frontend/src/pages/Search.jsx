import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, fmtBytes, fmtDate, fmtRiskScore } from '../utils/api.js'
import Badge from '../components/Badge.jsx'

const SUGGESTIONS = ['HDFC', 'SBI', 'PhonePe', 'Paytm', 'self-signed', 'sms', 'banking', 'com.bankshield']

export default function Search() {
  const [query, setQuery] = useState('')
  const [results, setResults] = useState([])
  const [searched, setSearched] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  async function run(e) {
    e?.preventDefault()
    if (!query.trim()) return
    setLoading(true)
    setError(null)
    setSearched(true)
    try {
      const res = await api.search(query)
      setResults(res.results || [])
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div>
      <div className="card mb">
        <div className="card-title">
          <span className="accent-bar" /> Search Threat Intelligence
        </div>
        <form className="row" onSubmit={run}>
          <input
            type="text"
            className="search-input"
            placeholder="Package name, file hash, C2 host, permission, bank name…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            autoFocus
          />
          <button className="btn btn-primary" type="submit" disabled={loading || !query.trim()}>
            {loading ? <span className="spin" /> : 'Search'}
          </button>
        </form>
        <div className="row mt" style={{ flexWrap: 'wrap', gap: 6 }}>
          {SUGGESTIONS.map((s) => (
            <button key={s} className="btn btn-ghost" style={{ fontSize: 11, padding: '5px 12px' }} onClick={() => setQuery(s)}>
              {s}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="notice notice-error">
          <span>⚠️</span>
          <span>{error}</span>
        </div>
      )}

      {searched && !loading && !error && (
        <div className="card">
          <div className="card-title">
            <span className="accent-bar" /> Results ({results.length})
          </div>
          {results.length ? (
            <table className="table">
              <thead>
                <tr>
                  <th>Package</th>
                  <th>Risk</th>
                  <th>Score</th>
                  <th>Graph</th>
                  <th>File</th>
                  <th>Analyzed</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {results.map((r) => (
                  <tr key={r.job_id}>
                    <td className="mono">{r.package_name || r.file_name}</td>
                    <td><Badge status={r.risk_class} /></td>
                    <td className="mono">
                      {fmtRiskScore(r)}
                      {r.method === 'rule_based' && <span className="faint"> (heuristic)</span>}
                    </td>
                    <td>
                      {r.graph === 'COMPLETED' ? (
                        <span className="text-sm" style={{ color: 'var(--low)' }}>●</span>
                      ) : (
                        <span className="faint">—</span>
                      )}
                    </td>
                    <td className="mono">{fmtBytes(r.file_size_bytes)}</td>
                    <td className="mono">{fmtDate(r.completed_at || r.analyzed_at)}</td>
                    <td>
                      <Link to={`/result/${r.job_id}`} className="btn btn-ghost" style={{ padding: '5px 12px', fontSize: 12 }}>
                        Open →
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <div className="empty">
              <div className="icon">🔍</div>
              No matches for “{query}”.
            </div>
          )}
        </div>
      )}
    </div>
  )
}