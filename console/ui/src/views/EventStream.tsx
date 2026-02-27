import { useEffect, useRef, useState } from 'react'

interface EventRow {
  event_id: string
  timestamp_ns: number
  session_id: string
  event_type: string
  verdict: string
  rule_id: string
  reason: string
}

const BASE = ''

function fmtTime(ns: number) {
  return new Date(ns / 1e6).toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

function shortID(id: string) {
  return id.slice(0, 8) + '…'
}

export default function EventStream() {
  const [events, setEvents] = useState<EventRow[]>([])
  const [live, setLive] = useState(true)
  const [verdictFilter, setVerdictFilter] = useState('')
  const [typeFilter, setTypeFilter] = useState('')
  const [newIds, setNewIds] = useState<Set<string>>(new Set())
  const esRef = useRef<EventSource | null>(null)

  const fetchEvents = () => {
    const params = new URLSearchParams({ limit: '200' })
    if (verdictFilter) params.set('verdict', verdictFilter)
    if (typeFilter) params.set('event_type', typeFilter)
    fetch(`${BASE}/api/events?${params}`)
      .then(r => r.json())
      .then(setEvents)
      .catch(() => {})
  }

  useEffect(() => { fetchEvents() }, [verdictFilter, typeFilter])

  useEffect(() => {
    if (!live) {
      esRef.current?.close()
      esRef.current = null
      return
    }
    const es = new EventSource(`${BASE}/api/events/stream`)
    esRef.current = es
    es.onmessage = (e) => {
      try {
        const row: EventRow = JSON.parse(e.data)
        setEvents(prev => [row, ...prev].slice(0, 500))
        setNewIds(prev => new Set([...prev, row.event_id]))
        setTimeout(() => setNewIds(prev => { const n = new Set(prev); n.delete(row.event_id); return n }), 600)
      } catch {}
    }
    return () => es.close()
  }, [live])

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <div className="toolbar">
        <span className="toolbar-label">VERDICT</span>
        <select className="select" value={verdictFilter} onChange={e => setVerdictFilter(e.target.value)}>
          <option value="">ALL</option>
          <option value="ALLOW">ALLOW</option>
          <option value="DENY">DENY</option>
          <option value="BLOCK_HARD">BLOCK_HARD</option>
          <option value="CONFIRM">CONFIRM</option>
        </select>
        <span className="toolbar-label">TYPE</span>
        <select className="select" value={typeFilter} onChange={e => setTypeFilter(e.target.value)}>
          <option value="">ALL</option>
          <option value="exec">exec</option>
          <option value="file_open">file_open</option>
          <option value="file_write">file_write</option>
          <option value="net_connect">net_connect</option>
          <option value="net_dns">net_dns</option>
          <option value="privilege_op">privilege_op</option>
          <option value="tool_invoke">tool_invoke</option>
          <option value="session_start">session_start</option>
          <option value="session_end">session_end</option>
        </select>
        <button className={`btn ${live ? 'active' : ''}`} onClick={() => setLive(l => !l)}>
          {live ? '⬤ LIVE' : '◯ PAUSED'}
        </button>
        <button className="btn" onClick={fetchEvents}>↺ REFRESH</button>
        <div className="spacer" />
        <span className="count-badge">{events.length} EVENTS</span>
      </div>

      <div className="table-wrap">
        {events.length === 0 ? (
          <div className="empty">NO EVENTS — WAITING FOR AGENT ACTIVITY</div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>TIME</th>
                <th>VERDICT</th>
                <th>EVENT TYPE</th>
                <th>RULE</th>
                <th>SESSION</th>
                <th>REASON</th>
                <th>EVENT ID</th>
              </tr>
            </thead>
            <tbody>
              {events.map(ev => (
                <tr key={ev.event_id} className={newIds.has(ev.event_id) ? 'new-row' : ''}>
                  <td className="ts">{fmtTime(ev.timestamp_ns)}</td>
                  <td><span className={`verdict verdict-${ev.verdict}`}>{ev.verdict}</span></td>
                  <td className="event-type">{ev.event_type}</td>
                  <td className="rule-id">{ev.rule_id}</td>
                  <td className="session-id">{shortID(ev.session_id)}</td>
                  <td style={{ color: 'var(--text-dim)', fontSize: 10 }}>{ev.reason || '—'}</td>
                  <td className="session-id">{shortID(ev.event_id)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
