import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { useEffect, useState } from 'react'
import { api } from '../utils/api.js'

const TITLES = {
  '/': 'Dashboard',
  '/graph': 'Knowledge Graph',
  '/search': 'Threat Search',
}

function ShieldIcon() {
  return (
    <svg className="brand-logo" viewBox="0 0 64 64">
      <defs>
        <linearGradient id="lg" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#38bdf8" />
          <stop offset="1" stopColor="#3b82f6" />
        </linearGradient>
      </defs>
      <path d="M32 4 L56 14 V32 C56 47 45 56 32 60 C19 56 8 47 8 32 V14 Z" fill="url(#lg)" />
      <path d="M23 32 l6 6 l12 -13" fill="none" stroke="#0b1220" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

function Icon({ d, viewBox = '0 0 24 24' }) {
  return (
    <svg viewBox={viewBox} fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <path d={d} />
    </svg>
  )
}

const NAV = [
  { to: '/', label: 'Dashboard', d: 'M3 12l9-9 9 9M5 10v10a1 1 0 001 1h12a1 1 0 001-1V10M9 21v-6h6v6' },
  { to: '/graph', label: 'Knowledge Graph', d: 'M12 2a3 3 0 013 3c0 .5-.1 1-.3 1.4l4.6 3.2a3 3 0 11-1.2 1.8L13.6 8a3 3 0 11-3.2 0l-4.5 3.4a3 3 0 11-1.2-1.8l4.6-3.2A3 3 0 0112 2z' },
  { to: '/search', label: 'Threat Search', d: 'M21 21l-4.3-4.3M17 10a7 7 0 11-14 0 7 7 0 0114 0z' },
]

export default function Layout() {
  const location = useLocation()
  const [health, setHealth] = useState('…')

  useEffect(() => {
    let alive = true
    api
      .graphOverview()
      .then(() => alive && setHealth('online'))
      .catch(() => alive && setHealth('offline'))
    return () => {
      alive = false
    }
  }, [])

  const title = Object.entries(TITLES).find(([k]) => location.pathname.startsWith(k))?.[1] || 'Dashboard'

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <ShieldIcon />
          <div>
            <div className="brand-name">
              Bank<span>Shield</span>
            </div>
            <div className="brand-sub">Malware Intelligence</div>
          </div>
        </div>
        <nav className="nav">
          <div className="nav-label">Platform</div>
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} className={({ isActive }) => `nav-item${isActive ? ' active' : ''}`}>
              <Icon d={n.d} />
              <span>{n.label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">
          <span className="dot" />
          {health} · v1.2
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <div className="topbar-title">{title}</div>
          <div className="topbar-right">
            <span>Banking Malware Threat Intelligence</span>
          </div>
        </header>
        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  )
}