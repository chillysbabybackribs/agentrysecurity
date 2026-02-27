import { useState } from 'react'
import EventStream from './views/EventStream'
import AlertTriage from './views/AlertTriage'
import SystemHealth from './views/SystemHealth'
import './app.css'

type View = 'events' | 'alerts' | 'health'

export default function App() {
  const [view, setView] = useState<View>('events')

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <span className="brand-icon">◈</span>
          <span className="brand-name">AGENT<span className="brand-accent">EDR</span></span>
          <span className="brand-sub">MANAGEMENT CONSOLE</span>
        </div>
        <nav className="nav">
          {(['events', 'alerts', 'health'] as View[]).map(v => (
            <button
              key={v}
              className={`nav-btn ${view === v ? 'active' : ''}`}
              onClick={() => setView(v)}
            >
              {v === 'events' && '⬡ EVENT STREAM'}
              {v === 'alerts' && '⚠ ALERT TRIAGE'}
              {v === 'health' && '◎ SYSTEM HEALTH'}
            </button>
          ))}
        </nav>
        <div className="status-indicator">
          <span className="pulse" />
          <span className="status-text">LIVE</span>
        </div>
      </header>

      <main className="main">
        {view === 'events' && <EventStream />}
        {view === 'alerts' && <AlertTriage />}
        {view === 'health' && <SystemHealth />}
      </main>
    </div>
  )
}
