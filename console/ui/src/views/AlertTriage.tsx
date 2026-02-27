import { useEffect, useState } from 'react'

interface AlertRow {
  event_id: string
  timestamp_ns: number
  session_id: string
  event_type: string
  verdict: string
  rule_id: string
  reason: string
}

function fmtTime(ns: number) {
  return new Date(ns / 1e6).toLocaleString('en-US', {
    hour12: false, month: 'short', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit'
  })
}

function shortID(id: string) { return id.slice(0, 8) + '…' }

function severityOf(row: AlertRow): 'critical' | 'high' | 'medium' {
  if (row.verdict === 'BLOCK_HARD' || row.event_type === 'security_unattested_process') return 'critical'
  if (row.verdict === 'DENY') return 'high'
  return 'medium'
}

const SEV_COLOR = {
  critical: 'var(--red)',
  high: 'var(--amber)',
  medium: 'var(--blue)',
}

const SEV_LABEL = {
  critical: '■ CRITICAL',
  high: '▲ HIGH',
  medium: '● MEDIUM',
}

export default function AlertTriage() {
  const [alerts, setAlerts] = useState<AlertRow[]>([])
  const [sevFilter, setSevFilter] = useState<string>('')
  const [loading, setLoading] = useState(true)

  const fetch_ = () => {
    setLoading(true)
    fetch('/api/alerts')
      .then(r => r.json())
      .then(data => { setAlerts(data); setLoading(false) })
      .catch(() => setLoading(false))
  }

  useEffect(() => { fetch_(); const t = setInterval(fetch_, 5000); return () => clearInterval(t) }, [])

  const filtered = sevFilter
    ? alerts.filter(a => severityOf(a) === sevFilter)
    : alerts

  const critCount = alerts.filter(a => severityOf(a) === 'critical').length
  const highCount = alerts.filter(a => severityOf(a) === 'high').length

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <div className="toolbar">
        <span className="toolbar-label">SEVERITY</span>
        {(['', 'critical', 'high', 'medium'] as const).map(s => (
          <button key={s} className={`btn ${sevFilter === s ? 'active' : ''}`} onClick={() => setSevFilter(s)}>
            {s === '' ? 'ALL' : SEV_LABEL[s]}
          </button>
        ))}
        <button className="btn" onClick={fetch_}>↺ REFRESH</button>
        <div className="spacer" />
        {critCount > 0 && <span style={{ fontFamily: 'var(--mono)', fontSize: 10, color: 'var(--red)' }}>
          {critCount} CRITICAL
        </span>}
        {highCount > 0 && <span style={{ fontFamily: 'var(--mono)', fontSize: 10, color: 'var(--amber)', marginLeft: 12 }}>
          {highCount} HIGH
        </span>}
        <span className="count-badge" style={{ marginLeft: 12 }}>{alerts.length} TOTAL</span>
      </div>

      <div className="table-wrap">
        {loading ? (
          <div className="empty">LOADING…</div>
        ) : filtered.length === 0 ? (
          <div className="empty">NO ALERTS — SYSTEM NOMINAL</div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>SEV</th>
                <th>TIME</th>
                <th>VERDICT</th>
                <th>EVENT TYPE</th>
                <th>RULE</th>
                <th>SESSION</th>
                <th>REASON</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map(ev => {
                const sev = severityOf(ev)
                return (
                  <tr key={ev.event_id}>
                    <td>
                      <span style={{
                        fontFamily: 'var(--mono)', fontSize: 9, fontWeight: 700,
                        letterSpacing: '0.08em', color: SEV_COLOR[sev]
                      }}>
                        {SEV_LABEL[sev]}
                      </span>
                    </td>
                    <td className="ts">{fmtTime(ev.timestamp_ns)}</td>
                    <td><span className={`verdict verdict-${ev.verdict}`}>{ev.verdict}</span></td>
                    <td className="event-type">{ev.event_type}</td>
                    <td className="rule-id">{ev.rule_id}</td>
                    <td className="session-id">{shortID(ev.session_id)}</td>
                    <td style={{ color: 'var(--text-dim)', fontSize: 10 }}>{ev.reason || '—'}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
