/**
 * buildLocalGraph — constructs a D3-compatible {nodes, links} graph from a
 * BankShield analysis report WITHOUT requiring Neo4j.
 *
 * Used as the fallback in AnalysisResult.jsx (per-APK graph tab) and
 * GraphExplorer.jsx (Load all APKs / Search in local mode).
 *
 * Returns null if the report has no useful data to visualise.
 */
export function buildLocalGraph(report) {
  if (!report) return null
  const nodes = []
  const links = []
  const seen = new Set()

  function addNode(id, type, extra = {}) {
    if (!id || seen.has(id)) return
    seen.add(id)
    nodes.push({ id, type, ...extra })
  }
  function addLink(source, target, type) {
    if (source && target && seen.has(source) && seen.has(target))
      links.push({ source, target, type })
  }

  const sha = report?.intake?.sha256
  const pkg = report?.static?.manifest?.package_name
  const apkId = sha || pkg || 'apk'
  const riskClass = report?.ml?.risk_class
  const tamper = report?.twin?.tamper_risk_score

  // ── APK node (always present) ─────────────────────────────────────────
  addNode(apkId, 'APK', {
    sha256: sha,
    package_name: pkg,
    file_name: report?.intake?.file_name,
    risk_class: riskClass,
    method: report?.ml?.method,
    confidence: report?.ml?.confidence,
    score: report?.ml?.score,
    tamper_score: tamper,
    tamper_measured: report?.twin?.reference_available !== false,
  })

  // ── Certificate node ──────────────────────────────────────────────────
  const cert = report?.static?.certificate
  if (cert) {
    const certId = cert.sha256_fingerprint || cert.subject_org || 'cert'
    addNode(certId, 'Certificate', {
      subject_cn: cert.subject_cn,
      subject_org: cert.subject_org,
      valid_from: cert.not_before,
      valid_to: cert.not_after,
      is_self_signed: cert.is_self_signed,
    })
    addLink(apkId, certId, 'SIGNED_WITH')
  }

  // ── C2 Server nodes (from twin engine) ───────────────────────────────
  const c2Servers = report?.twin?.c2_servers || []
  c2Servers.forEach((c2) => {
    const c2Id = `c2-${c2}`
    addNode(c2Id, 'C2Server', { ip_address: c2, hostname: c2, port: null })
    addLink(apkId, c2Id, 'CONNECTS_TO')
  })

  // ── Injected IP addresses from string extraction ──────────────────────
  const ips = report?.static?.strings?.findings?.ip_address || []
  ips.slice(0, 5).forEach((ip) => {
    const ipId = `ip-${ip}`
    if (!seen.has(ipId)) {
      addNode(ipId, 'IP', { ip_address: ip })
      addLink(apkId, ipId, 'COMMUNICATES')
    }
  })

  // ── Bank node (from twin engine match) ────────────────────────────────
  const twin = report?.twin
  if (twin?.status === 'MATCHED' && twin?.matched_real_app) {
    const bankId = `bank-${twin.matched_real_app}`
    addNode(bankId, 'Bank', {
      bank_name: twin.matched_real_app,
      package_name: pkg,
    })
    addLink(apkId, bankId, 'CLONES')
  }

  // ── VT detections as a Campaign node if heavily flagged ───────────────
  const vt = report?.vt
  if (vt?.status === 'COMPLETED' && (vt?.malicious_count || 0) > 5) {
    const campId = `vt-campaign-${vt.threat_label || 'unknown'}`
    addNode(campId, 'Campaign', {
      campaign_name: vt.threat_label || 'Unknown Threat',
      active: true,
      target_country: 'IN',
    })
    addLink(apkId, campId, 'PART_OF')
  }

  if (nodes.length === 0) return null
  return { root: apkId, nodes, links, _source: 'local' }
}
