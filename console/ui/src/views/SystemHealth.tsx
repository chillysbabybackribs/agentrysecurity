import { useEffect, useState } from 'react'

interface Health {
  status: string
  timestamp: string
  total_events: number
  allow_count: number
  deny_count: number
  block_count: number
  db_size_bytes: number
}

function fmtBytes(b: number) {
  if (b < 1024) return `${b} B`
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`
  return `${(b / (1024 * 1024)).toFixed(2)} MB`
}

function fmtTime(ts: string) {
  return new Date(ts).toLocaleTimeString('en-US', { hour12: false })
}

export default function SystemHealth() {
  const [health, setHealth] = useState<Health | null>(null)
  const [error, setError] = useState(false)

  const fetch_ = () => {
    fetch('/api/health')
      .then(r => r.json())
      .then(d => { setHealth(d); setError(false) })
      .catch(() => setError(true))
  }

  useEffect(() => { fetch_(); const t = setInterval(fetch_, 3000); return () => clearInterval(t) }, [])

  if (error) return (
    <div className="empty" style={{ color: 'var(--red)' }}>
      ✕ ENFORCER UNREACHABLE — IS THE DAEMON RUNNING?
    </div>
  )

  if (!health) return <div className="empty">LOADING…</div>

  const blockRate = health.total_events > 0
    ? ((health.block_count / health.total_events) * 100).toFixed(1)
    : '0.0'

  const denyRate = health.total_events > 0
    ? ((health.deny_count / health.total_events) * 100).toFixed(1)
    : '0.0'

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <div className="toolbar">
        <span className="toolbar-label">LAST UPDATED</span>
        <span style={{ fontFamily: 'var(--mono)', fontSize: 11, color: 'var(--text)' }}>
          {fmtTime(health.timestamp)}
        </span>
        <div className="spacer" />
        <span style={{
          fontFamily: 'var(--mono)', fontSize: 10,
          color: health.status === 'ok' ? 'var(--green)' : 'var(--red)',
          letterSpacing: '0.15em'
        }}>
          {health.status === 'ok' ? '◎ ENFORCER ONLINE' : '✕ ENFORCER ERROR'}
        </span>
      </div>

      <div className="health-grid">
        <div className="health-card">
          <div className="health-card-label">TOTAL EVENTS</div>
          <div className="health-card-value">{health.total_events.toLocaleString()}</div>
          <div className="health-card-sub">all-time event log entries</div>
        </div>

        <div className="health-card">
          <div className="health-card-label">ALLOWED</div>
          <div className="health-card-value green">{health.allow_count.toLocaleString()}</div>
          <div className="health-card-sub">verdict = ALLOW</div>
        </div>

        <div className="health-card">
          <div className="health-card-label">DENIED</div>
          <div className="health-card-value amber">{health.deny_count.toLocaleString()}</div>
          <div className="health-card-sub">{denyRate}% of total events</div>
        </div>

        <div className="health-card">
          <div className="health-card-label">BLOCK_HARD</div>
          <div className={`health-card-value ${health.block_count > 0 ? 'red' : ''}`}>
            {health.block_count.toLocaleString()}
          </div>
          <div className="health-card-sub">{blockRate}% of total — session terminations</div>
        </div>

        <div className="health-card">
          <div className="health-card-label">DB SIZE</div>
          <div className="health-card-value">{fmtBytes(health.db_size_bytes)}</div>
          <div className="health-card-sub">SQLite WAL event store</div>
        </div>

        <div className="health-card">
          <div className="health-card-label">ENFORCEMENT</div>
          <div className="health-card-value green" style={{ fontSize: 16, marginTop: 4 }}>PHASE 0</div>
          <div className="health-card-sub">SDK intercept · policy engine · SQLite</div>
        </div>
      </div>
    </div>
  )
}
