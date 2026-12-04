import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../utils/api.js'
import PlatformShieldVisual from '../components/PlatformShieldVisual.jsx'

const STAGES = ['Intake & fingerprint', 'Static inspection', 'Digital twin match', 'Reputation lookup', 'Feature extraction', 'ML risk scoring', 'Analyst narrative', 'Threat graph linking', 'Evidence & reporting']

export default function Platform() {
  const [overview, setOverview] = useState(null)
  useEffect(() => { api.graphOverview().then(setOverview).catch(() => {}) }, [])
  return <div className="platform-page">
    <section className="platform-hero"><div className="platform-copy"><div className="section-kicker">THE BANKSHIELD PLATFORM</div><h1>Banking app defense,<br/><em>built from evidence.</em></h1><p>A purpose-built APK threat intelligence workflow for teams protecting Indian public-sector banking customers and services.</p><div className="row hero-actions"><Link to="/analyze" className="btn btn-primary">Start an analysis ↗</Link><Link to="/search" className="btn btn-ghost">Explore APKs</Link></div></div><PlatformShieldVisual /></section>
    <section className="platform-metrics"><div><strong>{overview?.total_apks ?? '—'}</strong><span>APKs analyzed</span></div><div><strong>{overview?.total_campaigns ?? '—'}</strong><span>Threat campaigns</span></div><div><strong>{overview?.total_nodes ?? '—'}</strong><span>Connected entities</span></div><div><strong>9</strong><span>Analysis stages</span></div></section>
    <section className="platform-value"><div className="section-heading"><div><div className="section-kicker">WHAT SETS IT APART</div><h2>Not just a scanner.<br/>A connected investigation.</h2></div><p>Move from a file-level verdict to an explainable view of app identity, behaviors, risk, and infrastructure.</p></div><div className="value-grid"><article><b>01</b><h3>Banking-aware twins</h3><p>Five complementary comparison levels help recognize near-identical and repackaged banking apps.</p></article><article><b>02</b><h3>Risk with reasons</h3><p>ML scoring is paired with concrete analysis signals and a readable analyst narrative.</p></article><article><b>03</b><h3>Connected evidence</h3><p>Explore APKs, domains, certificates, indicators, and campaign relationships through a knowledge graph.</p></article><article><b>04</b><h3>Investigation-ready output</h3><p>Keep findings, indicators, and downloadable reports alongside each analysis record.</p></article></div></section>
    <section className="pipeline-section"><div className="pipeline-intro"><div className="section-kicker">A CLEAR INVESTIGATION PATH</div><h2>Nine stages.<br/>One coherent story.</h2><p>Every assessment moves through a repeatable workflow, turning raw application files into actionable intelligence.</p><Link to="/graph" className="text-link">Explore the threat graph ↗</Link></div><div className="pipeline-list">{STAGES.map((stage,i)=><div className="pipeline-item" key={stage}><span>{String(i+1).padStart(2,'0')}</span><strong>{stage}</strong><i>{i===STAGES.length-1?'Report':'›'}</i></div>)}</div></section>
    <section className="platform-bottom-cta"><div><div className="section-kicker">TAKE A CLOSER LOOK</div><h2>Explore your APK intelligence.</h2></div><div className="row"><Link to="/search" className="btn btn-ghost">Explore APKs</Link><Link to="/analyze" className="btn btn-primary">Analyze APK ↗</Link></div></section>
  </div>
}
