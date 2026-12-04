const BASE = '/api'

async function request(path, options = {}) {
  const res = await fetch(`${BASE}${path}`, options)
  if (!res.ok) {
    let detail = `HTTP ${res.status}`
    try {
      const body = await res.json()
      if (body.detail) detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail)
    } catch {
      /* ignore */
    }
    throw new Error(detail)
  }
  return res.json()
}

export const api = {
  uploadApk(file) {
    const form = new FormData()
    form.append('file', file)
    return request('/apk/upload', { method: 'POST', body: form })
  },
  ingestUrl(url) {
    return request('/apk/from-url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    })
  },
  getJob(id) {
    return request(`/jobs/${id}`)
  },
  getReport(id) {
    return request(`/reports/${id}`)
  },
  graphOverview() {
    return request('/graph/overview')
  },
  graphApk(sha256) {
    return request(`/graph/apk/${sha256}`)
  },
  graphCampaigns() {
    return request('/graph/campaigns')
  },
  graphCampaign(name) {
    return request(`/graph/campaign/${encodeURIComponent(name)}`)
  },
  graphSearch(q) {
    return request(`/graph/search?q=${encodeURIComponent(q)}`)
  },
  search(q, limit = 20) {
    return request(`/search?q=${encodeURIComponent(q)}&limit=${limit}`)
  },
  submitFeedback(payload) {
    return request('/feedback', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    })
  },
}

export const downloadUrl = (jobId, kind) => {
  if (kind === 'pdf') return `${BASE}/reports/${jobId}/pdf`
  if (kind === 'ioc-json') return `${BASE}/reports/${jobId}/ioc?format=json`
  if (kind === 'ioc-stix') return `${BASE}/reports/${jobId}/ioc?format=stix`
  return null
}

export const RISK_COLORS = {
  CRITICAL: '#dc2626',
  HIGH: '#ea580c',
  MEDIUM: '#f59e0b',
  LOW: '#22c55e',
}

export const RISK_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']

export function shortHash(h, n = 12) {
  if (!h) return '—'
  return h.length > n ? `${h.slice(0, n)}…` : h
}

export function fmtBytes(n) {
  if (n == null) return '—'
  const u = ['B', 'KB', 'MB', 'GB']
  let i = 0
  while (n >= 1024 && i < u.length - 1) {
    n /= 1024
    i += 1
  }
  return `${n.toFixed(1)} ${u[i]}`
}

export function fmtRiskScore(r) {
  if (!r) return '—'
  // Rule-based results expose 0-100 risk points; the ensemble exposes a
  // calibrated probability. Never present one as the other.
  if (r.method === 'rule_based') {
    return r.score == null ? 'heuristic' : `${Number(r.score).toFixed(1)} / 100`
  }
  return r.confidence ? `${(r.confidence * 100).toFixed(1)}%` : '—'
}

export function fmtDate(iso) {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('en-IN', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

export const STAGES = [
  { order: 1, key: 'INTAKE', name: 'File Intake' },
  { order: 2, key: 'STATIC_ANALYSIS', name: 'Static Analysis' },
  { order: 3, key: 'APP_TWIN', name: 'Twin Engine' },
  { order: 4, key: 'VIRUSTOTAL', name: 'VirusTotal' },
  { order: 5, key: 'FEATURE_ENGINEERING', name: 'Feature Engineering' },
  { order: 6, key: 'ML_SCORING', name: 'ML Scoring' },
  { order: 7, key: 'GENAI_ANALYSIS', name: 'GenAI Narrative' },
  { order: 8, key: 'KNOWLEDGE_GRAPH', name: 'Knowledge Graph' },
  { order: 9, key: 'REPORT_GENERATION', name: 'Report' },
]

export const STAGE_TO_PROGRESS = {
  1: 10, 2: 20, 3: 30, 4: 40, 5: 55, 6: 65, 7: 75, 8: 94, 9: 98, 10: 100,
}