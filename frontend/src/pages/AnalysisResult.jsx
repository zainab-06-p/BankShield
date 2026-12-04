import { useCallback, useEffect, useRef, useState } from 'react'
import { useParams, useSearchParams } from 'react-router-dom'
import {
  api,
  downloadUrl,
  shortHash,
  fmtBytes,
  fmtDate,
  RISK_COLORS,
  STAGES,
  STAGE_TO_PROGRESS,
} from '../utils/api.js'
import { buildLocalGraph } from '../utils/graphUtils.js'
import StageProgress from '../components/StageProgress.jsx'
import RiskDial from '../components/RiskDial.jsx'
import RiskBars from '../components/RiskBars.jsx'
import KnowledgeGraph from '../components/KnowledgeGraph.jsx'
import Badge from '../components/Badge.jsx'

const TABS = [
  { key: 'overview', name: 'Overview' },
  { key: 'static', name: 'Static Analysis' },
  { key: 'twin', name: 'Twin Engine' },
  { key: 'ml', name: 'ML Scoring' },
  { key: 'genai', name: 'GenAI Narrative' },
  { key: 'graph', name: 'Knowledge Graph' },
  { key: 'downloads', name: 'Downloads & IOCs' },
]

function downloadFile(url, filename) {
  const a = document.createElement('a')
  a.href = url
  a.download = filename || ''
  document.body.appendChild(a)
  a.click()
  a.remove()
}

function ShapRow({ label, contribution }) {
  const abs = Math.abs(contribution || 0)
  return (
    <div className="prob-row">
      <div className="prob-head">
        <span className="cls" style={{ fontSize: 11, color: 'var(--text-dim)' }}>
          {label}
        </span>
        <span className="pct">{contribution > 0 ? '+' : ''}{contribution.toFixed(4)}</span>
      </div>
      <div className="prob-bar">
        <div
          className="prob-fill"
          style={{
            width: `${Math.min(abs * 100, 100)}%`,
            background: contribution > 0 ? 'var(--high)' : 'var(--low)',
          }}
        />
      </div>
    </div>
  )
}

function Dl({ k, v }) {
  return (
    <>
      <dt>{k}</dt>
      <dd>{v === null || v === undefined ? '—' : String(v)}</dd>
    </>
  )
}

export default function AnalysisResult() {
  const { jobId } = useParams()
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') || 'overview'

  const [job, setJob] = useState(null)
  const [report, setReport] = useState(null)
  const [graph, setGraph] = useState(null)
  const [error, setError] = useState(null)
  const [feedback, setFeedback] = useState(null)
  const [fbMsg, setFbMsg] = useState(null)
  const pollRef = useRef(null)

  const fetchReport = useCallback(async () => {
    try {
      const r = await api.getReport(jobId)
      setReport(r)

      // Try to get live Neo4j subgraph first; fall back to locally-built graph
      // so the Knowledge Graph tab always shows something useful even when
      // Neo4j is disabled or unreachable (Stage 8 status DISABLED/UNAVAILABLE).
      let graphData = null
      if (r.graph?.status === 'COMPLETED' && r.intake?.sha256) {
        try {
          graphData = await api.graphApk(r.intake.sha256)
        } catch {
          /* Neo4j subgraph fetch failed — fall through to local build */
        }
      }
      if (!graphData) {
        graphData = buildLocalGraph(r)
      }
      setGraph(graphData)

      if (pollRef.current) {
        clearInterval(pollRef.current)
        pollRef.current = null
      }
    } catch (e) {
      setError(e.message)
    }
  }, [jobId])

  useEffect(() => {
    let alive = true
    async function poll() {
      try {
        const j = await api.getJob(jobId)
        if (!alive) return
        setJob(j)
        if (j.status === 'COMPLETED' || j.status === 'FAILED') {
          if (pollRef.current) {
            clearInterval(pollRef.current)
            pollRef.current = null
          }
          if (j.status === 'COMPLETED') fetchReport()
        }
      } catch (e) {
        if (alive) setError(e.message)
      }
    }
    poll()
    pollRef.current = setInterval(poll, 3000)
    return () => {
      alive = false
      if (pollRef.current) clearInterval(pollRef.current)
    }
  }, [jobId, fetchReport])

  const completed = job?.status === 'COMPLETED'
  const failed = job?.status === 'FAILED'
  const progress = STAGE_TO_PROGRESS[job?.stage_number] ?? job?.progress ?? 0

  const stageMap = job?.stages || {}

  const narrative = report?.genai?.narrative
  const mitre = report?.genai?.mitre_techniques || []
  const shap = report?.ml?.explanation?.top_features || []
  const ioc = report?.reports?.ioc_counts || {}

  async function submitFeedback(verdict) {
    setFbMsg(null)
    try {
      const res = await api.submitFeedback({
        job_id: jobId,
        analyst_verdict: verdict,
        analyst_notes: 'Analyst review via BankShield UI',
      })
      setFeedback(verdict)
      setFbMsg(res.message || 'Feedback recorded.')
    } catch (e) {
      setFbMsg(`Error: ${e.message}`)
    }
  }

  if (error && !job) {
    return (
      <div className="card">
        <div className="notice notice-error">
          <span>⚠️</span>
          <span>Could not load job {jobId}: {error}</span>
        </div>
      </div>
    )
  }

  if (!job) {
    return (
      <div className="empty">
        <span className="spin" style={{ width: 30, height: 30, borderWidth: 3 }} />
        <div style={{ marginTop: 14 }}>Contacting analysis service…</div>
      </div>
    )
  }

  const verdictColor = RISK_COLORS[report?.ml?.risk_class]
  const ruleBased = report?.ml?.method === 'rule_based'
  // Rule-based scores are 0–100 risk points, not calibrated probabilities.
  const dialValue = ruleBased && report?.ml?.score != null
    ? report.ml.score / 100
    : report?.ml?.confidence
  const twinSimilarity = report?.twin?.twin_similarity_score
  const twinReference = report?.twin?.reference_available !== false
  const twinGenuine = report?.twin?.genuine_app_confirmed === true
  const twinSimilarityMeasured = twinReference && !twinGenuine && twinSimilarity != null

  return (
    <div>
      {/* Header */}
      <div className="card mb">
        <div className="row between" style={{ flexWrap: 'wrap', gap: 14 }}>
          <div>
            <div className="row" style={{ gap: 10 }}>
              <h2 style={{ fontSize: 19, fontWeight: 800 }}>
                {report?.static?.manifest?.package_name ||
                  job.intake?.package_name ||
                  report?.intake?.file_name ||
                  'APK Analysis'}
              </h2>
              <Badge status={job.status} />
              {report?.ml?.risk_class && <Badge status={report.ml.risk_class} />}
            </div>
            <div className="mono faint" style={{ marginTop: 6, fontSize: 12 }}>
              SHA-256 {shortHash(job.intake?.sha256 || report?.intake?.sha256, 20)}
              {' · '}
              {fmtBytes(job.intake?.file_size_bytes || report?.intake?.file_size_bytes)}
              {' · '}queued {fmtDate(job.intake?.queued_at || job.submitted_at)}
            </div>
          </div>
          <div className="row">
            {completed && (
              <>
                <button className="btn btn-primary" onClick={() => downloadFile(downloadUrl(jobId, 'pdf'), `${jobId}-report.pdf`)}>
                  ⬇ PDF Report
                </button>
                <button className="btn btn-ghost" onClick={() => downloadFile(downloadUrl(jobId, 'ioc-json'), `${jobId}-iocs.json`)}>
                  ⬇ IOC JSON
                </button>
              </>
            )}
          </div>
        </div>

        {/* Progress */}
        {!completed && (
          <div className="mt">
            <div className="row between mb">
              <span className="text-sm muted">
                {failed
                  ? 'Pipeline failed'
                  : job.status === 'QUEUED'
                    ? 'Queued — awaiting worker'
                    : `Running stage ${job.stage_number || '—'} of 9`}
              </span>
              <span className="mono text-sm" style={{ color: 'var(--accent)' }}>{progress}%</span>
            </div>
            <div className="progress-track">
              <div className="progress-fill" style={{ width: `${progress}%` }} />
            </div>
          </div>
        )}
      </div>

      {/* In-progress stepper */}
      {!completed && !failed && (
        <div className="card">
          <div className="card-title">
            <span className="accent-bar" /> Pipeline Stages
          </div>
          <StageProgress stages={STAGES} currentStage={stageMap} />
        </div>
      )}

      {failed && (
        <div className="notice notice-error">
          <span>⚠️</span>
          <span>Analysis failed for this submission. Check the worker logs for details.</span>
        </div>
      )}

      {/* Full report */}
      {completed && (
        <>
          <div className="tabs">
            {TABS.map((t) => (
              <button
                key={t.key}
                className={`tab${tab === t.key ? ' active' : ''}`}
                onClick={() => setParams({ tab: t.key })}
              >
                {t.name}
              </button>
            ))}
          </div>

          {/* OVERVIEW */}
          {tab === 'overview' && (
            <div className="grid grid-2" style={{ marginBottom: 20 }}>
              {report?.analyst_hint && (
                <div className={`notice ${report.analyst_hint.level === 'likely' ? 'notice-warn' : 'notice-info'}`} style={{ gridColumn: '1 / -1' }}>
                  <span>🔍</span>
                  <span>
                    <strong>{report.analyst_hint.title}.</strong> {report.analyst_hint.reason}
                    {report.analyst_hint.permission_driven && (
                      <>
                        {' '}Driver{report.analyst_hint.drivers?.length > 1 ? 's' : ''}:{' '}
                        <span className="mono">{report.analyst_hint.drivers?.join(', ') || '—'}</span>
                      </>
                    )}
                  </span>
                </div>
              )}
              <div className="card">
                <div className="card-title">
                  <span className="accent-bar" /> Verdict
                </div>
                <div className="risk-dial-wrap">
                  <RiskDial riskClass={report?.ml?.risk_class} confidence={dialValue}
                    scoreLabel={ruleBased ? (report?.ml?.score != null ? 'heuristic score' : 'heuristic estimate') : 'confidence'} />
                  <div style={{ flex: 1 }}>
                    <div className="mb" style={{ marginBottom: 8 }}>
                      <RiskBars probabilities={report?.ml?.probabilities} />
                      {report?.ml?.method === 'rule_based' && (
                        <p className="text-sm faint">Uncalibrated rule estimate. Analyst review required.</p>
                      )}
                    </div>
                    <div className="text-sm faint">
                      Method: {report?.ml?.method} · model {report?.ml?.model_version || '—'} · scored {fmtDate(report?.ml?.scored_at)}
                    </div>
                    {ruleBased && (
                      <div className="text-sm faint" style={{ marginTop: 4 }}>
                        Risk points: {report?.ml?.score != null ? `${Number(report.ml.score).toFixed(1)} / 100` : '—'}
                        {report?.ml?.fallback_reason ? ` · model unavailable: ${report.ml.fallback_reason}` : ''}
                      </div>
                    )}
                  </div>
                </div>
              </div>

              <div className="card">
                <div className="card-title">
                  <span className="accent-bar" /> Sample
                </div>
                <dl className="kv">
                  <Dl k="File" v={report?.intake?.file_name} />
                  <Dl k="Package" v={report?.static?.manifest?.package_name || job.intake?.package_name} />
                  <Dl k="Size" v={fmtBytes(report?.intake?.file_size_bytes)} />
                  <Dl k="DEX files" v={report?.intake?.dex_count} />
                  <Dl k="MD5" v={shortHash(report?.intake?.md5, 20)} />
                  <Dl k="SHA-1" v={shortHash(report?.intake?.sha1, 20)} />
                  <Dl k="SHA-256" v={report?.intake?.sha256} />
                  <Dl k="Twin match" v={
                    report?.twin?.status === 'NO_MATCH'
                      ? report?.twin?.message
                      : twinGenuine
                        ? 'Genuine certificate — reference app itself'
                        : twinSimilarityMeasured
                          ? `${Number(twinSimilarity).toFixed(1)}% similarity`
                          : 'Reference APK/cert unavailable — not measured'
                  } />
                </dl>
              </div>

              <div className="card">
                <div className="card-title">
                  <span className="accent-bar" /> Threat Signals
                </div>
                {mitre.length > 0 && (
                  <>
                    <div className="text-sm faint mb">MITRE ATT&amp;CK</div>
                    <div className="mb" style={{ marginBottom: 14 }}>
                      {mitre.map((m) => (
                        <span
                          key={typeof m === 'string' ? m : m.id}
                          className="chip"
                          title={typeof m === 'string' ? '' : `${m.name} — ${m.tactic}`}
                        >
                          {typeof m === 'string' ? m : `${m.id} · ${m.name}`}
                        </span>
                      ))}
                    </div>
                  </>
                )}
                <div className="kv">
                  <Dl k="Risk class" v={report?.ml?.risk_class} />
                  <Dl k="VT detections" v={report?.vt ? `${report.vt.malicious_count}/${report.vt.total_engines}` : undefined} />
                  <Dl k="Graph status" v={report?.graph?.status} />
                  <Dl k="Report status" v={report?.reports?.status} />
                </div>
                {report?.vt?.detection_ratio && (
                  <div className="mt">
                    <RiskBars probabilities={{ 'MEDIUM': 0, ...(report.vt.detection_ratio > 0.5 ? { HIGH: report.vt.detection_ratio } : { LOW: 1 - report.vt.detection_ratio }) }} />
                  </div>
                )}
                {shap?.length > 0 && (
                  <div className="mt">
                    <div className="text-sm faint mb">Why it scored {report?.ml?.risk_class} — top drivers</div>
                    {shap.slice(0, 4).map((f) => (
                      <ShapRow key={f.feature} label={f.feature} contribution={f.contribution} />
                    ))}
                  </div>
                )}
              </div>

              <div className="card">
                <div className="card-title">
                  <span className="accent-bar" /> Knowledge Graph
                </div>
                {graph ? (
                  <>
                    <div className="text-sm faint mb">
                      {graph.nodes.length} entities · {graph.links.length} relationships · root{' '}
                      <span className="mono">{graph.root.slice(0, 10)}…</span>
                    </div>
                    <KnowledgeGraph data={graph} height={260} />
                  </>
                ) : (
                  <div className="empty">
                    <div className="icon">🕸️</div>
                    {report?.graph?.status === 'UNAVAILABLE' || report?.graph?.status === 'DISABLED'
                      ? 'Knowledge graph is disabled — Neo4j not configured in this deployment.'
                      : report?.graph?.status === 'COMPLETED'
                        ? 'No campaign connections found for this sample.'
                        : 'Graph data unavailable. Visit the Graph Explorer for a platform-wide view.'}
                  </div>
                )}
                <div className="row mt">
                  <span className="chip">{report?.graph?.nodes_created ?? 0} nodes created</span>
                  <span className="chip">{report?.graph?.relationships_created ?? 0} rels created</span>
                  <span className="chip">{report?.graph?.campaign_linkages ?? 0} campaign links</span>
                </div>
              </div>
            </div>
          )}

          {/* STATIC */}
          {tab === 'static' && (
            <div className="grid grid-2">
              <div className="card">
                <div className="card-title">
                  <span className="accent-bar" /> Permissions
                </div>
                {(() => {
                  const perms = report?.static?.permissions || {}
                  // Support both flat array (legacy) and tiered dict from Stage 2
                  const tiers = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']
                  const tierColor = {
                    CRITICAL: 'var(--critical)',
                    HIGH: 'var(--high)',
                    MEDIUM: 'var(--medium)',
                    LOW: 'var(--low)',
                    UNKNOWN: 'var(--text-dim)',
                  }
                  const rows = []
                  if (Array.isArray(perms)) {
                    perms.forEach(p => rows.push({ perm: p, tier: 'UNKNOWN' }))
                  } else {
                    tiers.forEach(tier => {
                      ;(perms[tier] || []).forEach(p => rows.push({ perm: p, tier }))
                    })
                  }
                  return rows.length ? (
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                      {rows.map(({ perm, tier }) => (
                        <span
                          key={perm}
                          className="chip"
                          title={`Risk tier: ${tier}`}
                          style={{
                            borderLeft: `3px solid ${tierColor[tier]}`,
                            fontSize: 11,
                            textAlign: 'left',
                          }}
                        >
                          {perm}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <div className="empty">No permissions extracted.</div>
                  )
                })()}
                {/* Risk summary */}
                {report?.static?.permissions?.risk_summary && (
                  <dl className="kv mt">
                    <Dl k="Critical perms" v={report.static.permissions.risk_summary.critical_count} />
                    <Dl k="High-risk perms" v={report.static.permissions.risk_summary.high_count} />
                    <Dl k="Overall perm risk" v={report.static.permissions.risk_summary.overall_risk} />
                  </dl>
                )}
              </div>
              <div className="card">
                <div className="card-title">
                  <span className="accent-bar" /> Certificate
                </div>
                <dl className="kv">
                  <Dl k="Subject CN" v={report?.static?.certificate?.subject_cn} />
                  <Dl k="Subject Org" v={report?.static?.certificate?.subject_org} />
                  <Dl k="Issuer" v={report?.static?.certificate?.issuer_cn || report?.static?.certificate?.issuer_org || report?.static?.certificate?.issuer} />
                  <Dl k="SHA-256 fingerprint" v={report?.static?.certificate?.sha256_fingerprint} />
                  <Dl k="Self-signed" v={report?.static?.certificate?.is_self_signed != null ? String(report.static.certificate.is_self_signed) : undefined} />
                  <Dl k="Debug cert" v={report?.static?.certificate?.is_debug_cert != null ? String(report.static.certificate.is_debug_cert) : undefined} />
                  <Dl k="Validity (days)" v={report?.static?.certificate?.validity_days} />
                  <Dl k="Days since issued" v={report?.static?.certificate?.days_since_issued} />
                  <Dl k="Valid from" v={report?.static?.certificate?.valid_from} />
                  <Dl k="Valid to" v={report?.static?.certificate?.valid_to} />
                  <Dl k="Error" v={report?.static?.certificate?.error} />
                </dl>
              </div>
              <div className="card" style={{ gridColumn: '1 / -1' }}>
                <div className="card-title">
                  <span className="accent-bar" /> Notable Strings & Code Signals
                </div>
                {(() => {
                  const findings = report?.static?.strings?.findings || {}
                  const interestingKeys = ['otp_regex', 'banking_keywords', 'suspicious_commands', 'base64_payload', 'ip_address', 'url_http']
                  const keyLabel = {
                    otp_regex: '🔑 OTP patterns',
                    banking_keywords: '🏦 Banking keywords',
                    suspicious_commands: '⚙️ Suspicious commands',
                    base64_payload: '📦 Base64 payloads',
                    ip_address: '🌐 IP addresses',
                    url_http: '🔗 URLs',
                  }
                  const sections = interestingKeys
                    .map(k => ({ key: k, label: keyLabel[k], items: (findings[k] || []).slice(0, 8) }))
                    .filter(s => s.items.length > 0)
                  return sections.length ? (
                    <div style={{ display: 'grid', gap: 14 }}>
                      {sections.map(({ key, label, items }) => (
                        <div key={key}>
                          <div className="text-sm faint mb" style={{ marginBottom: 6 }}>{label}</div>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                            {items.map((s, i) => (
                              <span key={i} className="chip mono" style={{ fontSize: 10, maxWidth: 360, overflow: 'hidden', textOverflow: 'ellipsis' }}>{s}</span>
                            ))}
                          </div>
                        </div>
                      ))}
                      <div className="text-sm faint">
                        Total strings scanned: {report?.static?.strings?.total_strings_scanned ?? '—'}
                      </div>
                    </div>
                  ) : (
                    <div className="empty">No suspicious strings flagged (scanned {report?.static?.strings?.total_strings_scanned ?? 0} strings).</div>
                  )
                })()}
              </div>
            </div>
          )}

          {/* TWIN */}
          {tab === 'twin' && (
            <div className="card">
              <div className="card-title">
                <span className="accent-bar" /> App Twin Engine
              </div>
              <div className="row between mb">
                <Badge status={report?.twin?.status} />
                <span className="mono text-sm">{report?.twin?.risk_classification}</span>
              </div>
              {report?.twin?.status === 'NO_MATCH' ? (
                <>
                  <div className="notice notice-info">
                    <span>ℹ️</span>
                    <span>
                      <strong>No PSB twin matched.</strong>{' '}
                      {report.twin.message || 'This APK does not impersonate any known Indian PSB banking app in the registry.'}
                      {' '}This is <strong>not a false negative</strong> — the app may still be malware (see ML score and VirusTotal), it just isn&apos;t cloning a specific bank from the registry.
                    </span>
                  </div>
                  <div className="notice notice-warn mt" style={{ marginTop: 10 }}>
                    <span>⚠️</span>
                    <span>
                      To detect clones of <em>this specific malware family</em>, add its package name and cert fingerprint to the PSB registry.
                      The ML score and VT detections are the primary signals for generic malware like this one.
                    </span>
                  </div>
                </>
              ) : (
                <div className="row mb" style={{ alignItems: 'flex-start' }}>
                  <div style={{ flex: 1 }}>
                    {!twinReference && (
                      <div className="notice notice-warn mb" style={{ marginBottom: 12 }}>
                        <span>⚠️</span>
                        <span>
                          {report?.twin?.reference_note
                            || 'A package-name match was found, but the registry has no reference APK or certificate fingerprint for this app.'}
                          {' '}Tamper score <strong>0 means “not measured”</strong>, not “safe”.
                          Static/ML risk is the primary signal.
                        </span>
                      </div>
                    )}
                    <dl className="kv">
                      <Dl k="Matched app" v={report?.twin?.matched_real_app} />
                      <Dl k="Twin similarity" v={twinGenuine ? 'Genuine certificate (reference app itself)' : twinSimilarityMeasured ? `${Number(twinSimilarity).toFixed(1)}%` : 'Not measured (no reference)'} />
                      <Dl k="Tamper risk" v={twinReference && report?.twin?.tamper_risk_score != null ? `${Number(report.twin.tamper_risk_score).toFixed(1)} / 100` : 'Not measured (no reference)'} />
                      <Dl k="Risk classification" v={twinReference ? report?.twin?.risk_classification : 'UNKNOWN'} />
                      <Dl k="C2 confirmed" v={report?.twin?.c2_confirmed != null ? String(report.twin.c2_confirmed) : undefined} />
                    </dl>
                    {report?.twin?.c2_servers?.length > 0 && (
                      <div className="mt">
                        <div className="text-sm faint mb">Suspicious endpoints (unconfirmed)</div>
                        {report.twin.c2_servers.map(s => (
                          <span key={s} className="chip mono">{s}</span>
                        ))}
                      </div>
                    )}
                    {report?.twin?.injected_classes?.length > 0 && (
                      <div className="mt">
                        <div className="text-sm faint mb">Injected Classes ({report.twin.injected_classes.length})</div>
                        {report.twin.injected_classes.slice(0, 10).map(c => (
                          <span key={c} className="chip mono" style={{ fontSize: 10 }}>{c}</span>
                        ))}
                      </div>
                    )}
                    {/* Level breakdown */}
                    {report?.twin?.levels && (
                      <div className="mt">
                        <div className="text-sm faint mb">Level Breakdown</div>
                        <dl className="kv">
                          {Object.entries(report.twin.levels).map(([lvl, data]) => (
                            <Dl key={lvl} k={lvl} v={`${data.status ?? ''} — score contribution: ${data.score_contribution ?? 0}`} />
                          ))}
                        </dl>
                      </div>
                    )}
                  </div>
                  <div style={{ width: 180 }}>
                    {twinReference ? (
                      <RiskDial
                        riskClass={report?.twin?.risk_classification}
                        confidence={(report?.twin?.twin_similarity_score || 0) / 100}
                        size={120}
                        scoreLabel="similarity"
                      />
                    ) : (
                      <div className="empty" style={{ fontSize: 12 }}>
                        No reference to measure tamper risk
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* ML */}
          {tab === 'ml' && (
            <div className="grid grid-2">
              <div className="card">
                <div className="card-title">
                  <span className="accent-bar" /> {report?.ml?.method === 'rule_based' ? 'Heuristic Estimates' : 'Class Probabilities'}
                </div>
                <RiskBars probabilities={report?.ml?.probabilities} />
                <dl className="kv mt">
                  <Dl k="Method" v={report?.ml?.method} />
                  <Dl k="Model" v={report?.ml?.model_version || '—'} />
                  <Dl k="Score kind" v={report?.ml?.confidence_kind} />
                  <Dl k={ruleBased ? 'Risk points' : 'Confidence'} v={
                    ruleBased
                      ? (report?.ml?.score != null ? `${Number(report.ml.score).toFixed(1)} / 100` : undefined)
                      : (report?.ml?.confidence != null ? `${(report.ml.confidence * 100).toFixed(1)}%` : undefined)
                  } />
                  <Dl k="Scored at" v={fmtDate(report?.ml?.scored_at)} />
                  <Dl k="Fallback reason" v={report?.ml?.fallback_reason} />
                </dl>
                {ruleBased && (
                  <p className="text-sm faint">
                    The trained ensemble is not loaded, so these are uncalibrated rule points —
                    not a measured accuracy or a calibrated probability.
                  </p>
                )}
              </div>
              <div className="card">
                <div className="card-title">
                  <span className="accent-bar" /> SHAP Explanation ({report?.ml?.explanation?.method || 'shap'})
                </div>
                {shap.length ? (
                  <>
                    {shap.slice(0, 10).map((f) => (
                      <ShapRow key={f.feature} label={f.feature} contribution={f.contribution} />
                    ))}
                    <div className="text-sm faint mt">
                      Predicted class: <b>{report?.ml?.explanation?.predicted_class}</b> · base {report?.ml?.explanation?.base_value}
                    </div>
                    <div className="text-sm faint">{report?.ml?.explanation?.scope}</div>
                  </>
                ) : (
                  <div className="empty">No explanation available.</div>
                )}
              </div>
              <div className="card" style={{ gridColumn: '1 / -1' }}>
                <div className="card-title">
                  <span className="accent-bar" /> Feature Vector ({report?.features?.total_features ?? '—'} features)
                </div>
                {report?.features?.feature_names?.length ? (
                  <div>
                    {report.features.feature_names.slice(0, 40).map((f) => (
                      <span key={f} className="chip">{f}</span>
                    ))}
                    {report.features.feature_names.length > 40 && (
                      <span className="chip">+{report.features.feature_names.length - 40} more</span>
                    )}
                  </div>
                ) : (
                  <div className="empty">No feature vector.</div>
                )}
              </div>
            </div>
          )}

          {/* GENAI */}
          {tab === 'genai' && (
            <div className="card">
              <div className="card-title">
                <span className="accent-bar" /> AI-Generated Threat Narrative
              </div>
              <div className="row between mb">
                <Badge status={report?.genai?.status} />
                <span className="mono text-sm faint">
                  {report?.genai?.model_used} · {report?.genai?.generation_time_seconds?.toFixed(1)}s
                </span>
              </div>
              {mitre.length > 0 && (
                <div className="mb">
                  {mitre.map((m) => (
                    <span key={typeof m === 'string' ? m : m.id} className="chip">
                      {typeof m === 'string' ? m : `${m.id} · ${m.name}`}
                    </span>
                  ))}
                </div>
              )}
              {narrative ? (
                <div className="narrative">{narrative}</div>
              ) : (
                <div className="empty">Narrative not generated (GenAI disabled or failed).</div>
              )}
            </div>
          )}

          {/* GRAPH */}
          {tab === 'graph' && (
            <div className="card">
              <div className="card-title">
                <span className="accent-bar" /> Entity Relationship Map
                {graph?._source === 'local' && (
                  <span
                    className="chip"
                    style={{ marginLeft: 10, fontSize: 10, opacity: 0.7 }}
                    title="Neo4j not configured — graph built from analysis data"
                  >
                    📊 local data
                  </span>
                )}
                {graph && graph._source !== 'local' && (
                  <span
                    className="chip"
                    style={{ marginLeft: 10, fontSize: 10, color: 'var(--low)' }}
                  >
                    🔗 live Neo4j
                  </span>
                )}
              </div>
              <div className="row between mb">
                <div className="text-sm faint">
                  Root: <span className="mono">{graph?.root || report?.intake?.sha256 || '—'}</span>
                </div>
                <div className="row">
                  <span className="chip">{graph?.nodes?.length ?? report?.graph?.nodes_created ?? 0} nodes</span>
                  <span className="chip">{graph?.links?.length ?? report?.graph?.relationships_created ?? 0} edges</span>
                  <span className="chip">{report?.graph?.campaign_linkages ?? 0} campaign links</span>
                </div>
              </div>
              {graph ? (
                <>
                  <KnowledgeGraph data={graph} height={600} />
                  {graph._source === 'local' && (
                    <div className="notice notice-info" style={{ marginTop: 14 }}>
                      <span>ℹ️</span>
                      <span>
                        Graph built from static analysis + twin engine data.
                        Configure <b>NEO4J_URI</b> and <b>NEO4J_PASSWORD</b> in{' '}
                        <span className="mono">.env</span> to enable cross-APK campaign
                        linking and persistent graph intelligence.
                      </span>
                    </div>
                  )}
                </>
              ) : (
                <div className="empty">
                  <div className="icon">🕸️</div>
                  No graph data available — analysis may still be running.
                </div>
              )}
            </div>
          )}

          {/* DOWNLOADS */}
          {tab === 'downloads' && (
            <div className="grid grid-2">
              <div className="card">
                <div className="card-title">
                  <span className="accent-bar" /> Downloadable Artifacts
                </div>
                <div className="row mb">
                  <button className="btn btn-primary" onClick={() => downloadFile(downloadUrl(jobId, 'pdf'), `${jobId}-report.pdf`)}>
                    ⬇ CERT-grade PDF ({fmtBytes(report?.reports?.pdf_size_bytes)})
                  </button>
                  <button className="btn btn-ghost" onClick={() => downloadFile(downloadUrl(jobId, 'ioc-json'), `${jobId}-iocs.json`)}>
                    ⬇ IOC JSON
                  </button>
                  <button className="btn btn-ghost" onClick={() => downloadFile(downloadUrl(jobId, 'ioc-stix'), `${jobId}-iocs.stix.json`)}>
                    ⬇ STIX 2.1
                  </button>
                </div>
                <dl className="kv">
                  <Dl k="PDF path" v={report?.reports?.pdf_path} />
                  <Dl k="Status" v={report?.reports?.status} />
                  <Dl k="Generated" v={fmtDate(report?.reports?.generated_at)} />
                </dl>
              </div>
              <div className="card">
                <div className="card-title">
                  <span className="accent-bar" /> IOC Summary
                </div>
                {Object.keys(ioc).length ? (
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Type</th>
                        <th>Count</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(ioc).map(([k, v]) => (
                        <tr key={k}>
                          <td className="mono">{k}</td>
                          <td className="mono">{v}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : (
                  <div className="empty">No IOCs extracted.</div>
                )}
              </div>
              <div className="card" style={{ gridColumn: '1 / -1' }}>
                <div className="card-title">
                  <span className="accent-bar" /> Analyst Feedback
                </div>
                <div className="row">
                  {['BENIGN', 'SUSPICIOUS', 'MALICIOUS'].map((v) => (
                    <button
                      key={v}
                      className={`btn ${feedback === v ? 'btn-primary' : 'btn-ghost'}`}
                      onClick={() => submitFeedback(v)}
                    >
                      {v}
                    </button>
                  ))}
                </div>
                {fbMsg && <div className="notice notice-info mt" style={{ marginBottom: 0 }}><span>ℹ️</span><span>{fbMsg}</span></div>}
                <div className="text-sm faint mt">
                  Feedback is persisted and feeds the analyst learning loop for future twin-engine calibrations.
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  )
}
