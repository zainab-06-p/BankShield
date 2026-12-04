import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { useEffect, useState } from 'react'
import { api } from '../utils/api.js'

const NAV = [
  { to: '/', label: 'Home' },
  { to: '/search', label: 'Explore APKs' },
  { to: '/graph', label: 'Threat Graph' },
  { to: '/platform', label: 'Platform' },
]

export default function Layout() {
  const location = useLocation()
  const [health, setHealth] = useState('checking')
  const [menuOpen, setMenuOpen] = useState(false)

  useEffect(() => {
    let alive = true
    api.graphOverview().then(() => alive && setHealth('online')).catch(() => alive && setHealth('offline'))
    return () => { alive = false }
  }, [])

  useEffect(() => setMenuOpen(false), [location.pathname])

  return (
    <div className="site-shell">
      <header className="site-header">
        <NavLink to="/" className="site-brand" aria-label="BankShield home">
          <svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 3 5 7v8c0 6.8 4.7 13.1 11 15 6.3-1.9 11-8.2 11-15V7L16 3Z"/><path d="M11 12h10M11 16h10M11 20h6"/><circle cx="19" cy="20" r="1.5"/></svg>
          <span>BANKSHIELD<span className="brand-suffix">.AI</span></span>
        </NavLink>
        <nav className={`site-nav${menuOpen ? ' is-open' : ''}`} aria-label="Main navigation">
          {NAV.map((item) => <NavLink key={item.to} to={item.to} end={item.to === '/'}>{item.label}</NavLink>)}
        </nav>
        <div className="header-actions"><div className="header-status"><span className={`status-dot ${health}`} />{health === 'online' ? 'SYSTEM ONLINE' : health === 'offline' ? 'API OFFLINE' : 'CONNECTING'}</div><NavLink to="/analyze" className="header-analyze">Analyze APK <span>↗</span></NavLink></div>
        <button className="menu-toggle" onClick={() => setMenuOpen((open) => !open)} aria-label="Toggle navigation">☰</button>
      </header>
      <main className="page-content">{location.pathname !== '/' && location.pathname !== '/platform' && <div className="subpage-atmosphere" aria-hidden="true"><span className="ambient-ring"/><span className="ambient-sphere sphere-a"/><span className="ambient-sphere sphere-b"/><span className="ambient-poly"/></div>}<Outlet /></main>
      <footer className="site-footer">© 2026 BankShield · APK Threat Intelligence for Indian Public Sector Banks</footer>
    </div>
  )
}
