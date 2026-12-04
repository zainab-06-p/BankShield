import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../utils/api.js'
import ThreeHeroVisual from '../components/ThreeHeroVisual.jsx'

export default function Dashboard() {
  const [overview, setOverview] = useState(null)
  useEffect(() => { api.graphOverview().then(setOverview).catch(() => {}) }, [])
  return <div className="dashboard-page">
    <section className="landing-hero">
      <div className="hero-rings" />
      <div className="landing-copy">
        <div className="hero-eyebrow">APK THREAT INTELLIGENCE PLATFORM</div>
        <h1>APK THREAT<br/>INTELLIGENCE<br/>PLATFORM</h1>
        <p>Detect fake, tampered, and malicious banking applications for Indian Public Sector Banks before they reach end users.</p>
        <div className="row hero-actions"><Link to="/platform" className="btn btn-primary">Explore platform</Link><Link to="/analyze" className="btn btn-ghost">Analyze APK</Link></div>
        <div className="hero-live"><span className="status-dot online"/> 9-stage forensic pipeline · static analysis · ML risk scoring</div>
      </div>
      <ThreeHeroVisual />
    </section>

    <section className="home-intro page-section">
      <div className="section-kicker">BUILT FOR BANKING THREATS</div>
      <h2>One APK. A complete<br/><em>threat picture.</em></h2>
      <p className="section-lede">BankShield brings deep Android forensics, intelligence correlation, and analyst-ready reporting into one clear workflow—so teams can move from suspicious file to confident decision faster.</p>
      <Link to="/platform" className="text-link">See how BankShield works <span>↗</span></Link>
    </section>

    <section className="home-metrics" aria-label="BankShield platform statistics">
      <div><strong>9</strong><span>forensic analysis stages</span></div>
      <div><strong>5</strong><span>digital twin comparison levels</span></div>
      <div><strong>{overview?.total_apks ?? '—'}</strong><span>APKs indexed</span></div>
      <div><strong>{overview?.total_campaigns ?? '—'}</strong><span>campaigns correlated</span></div>
    </section>

    <section className="home-capabilities page-section" id="features">
      <div className="section-heading"><div><div className="section-kicker">WHY BANKSHIELD</div><h2>More context.<br/>Less guesswork.</h2></div><p>Every signal is useful on its own. Together, they help surface what a suspicious app is doing, who it resembles, and where it connects.</p></div>
      <div className="capability-grid">
        <article className="capability-card capability-wide"><img className="capability-art capability-art-identity" src="/images/identity-shield.webp" alt="" aria-hidden="true"/><div className="capability-mark mark-fingerprint">◉</div><div className="capability-number">01 / IDENTITY</div><h3>Catch the convincing clones</h3><p>Compare package identity, certificates, resources, and visual fingerprints against known public-sector banking apps with a five-level digital twin engine.</p><Link to="/search">Explore APK intelligence ↗</Link></article>
        <article className="capability-card"><img className="capability-art capability-art-behavior" src="/images/behavior-core.webp" alt="" aria-hidden="true"/><div className="capability-mark">⌁</div><div className="capability-number">02 / BEHAVIOR</div><h3>See beyond the manifest</h3><p>Trace risky permissions, embedded indicators, suspicious code patterns, and command-and-control infrastructure.</p></article>
        <article className="capability-card"><img className="capability-art capability-art-evidence" src="/images/evidence-network.webp" alt="" aria-hidden="true"/><div className="capability-mark">✳</div><div className="capability-number">03 / EVIDENCE</div><h3>Turn findings into action</h3><p>Review calibrated risk scoring, connected threat entities, concise analyst narratives, and exportable evidence.</p><Link to="/graph">View threat graph ↗</Link></article>
      </div>
    </section>

    <section className="home-proof"><div className="proof-copy"><div className="section-kicker">MADE TO WORK AS A SYSTEM</div><h2>From first scan<br/>to connected insight.</h2><p>BankShield links each APK to its fingerprints, findings, infrastructure, risk signals, and related campaigns. Analysts get one place to explore the evidence and share a clear outcome.</p><Link to="/platform" className="btn btn-ghost">Explore the platform</Link></div><div className="proof-steps"><div><b>01</b><span><strong>Ingest</strong><small>Fingerprint and validate the APK</small></span></div><div><b>02</b><span><strong>Investigate</strong><small>Run static, twin, and ML analysis</small></span></div><div><b>03</b><span><strong>Connect</strong><small>Correlate indicators and campaigns</small></span></div><div><b>04</b><span><strong>Respond</strong><small>Review evidence and export reports</small></span></div></div></section>
    <section className="home-cta"><div><div className="section-kicker">READY WHEN YOU ARE</div><h2>Put an APK under the microscope.</h2><p>Start a forensic assessment and explore every signal in one place.</p></div><Link to="/analyze" className="btn btn-primary">Analyze an APK <span>↗</span></Link></section>
  </div>
}
