export type Verdict = 'ALLOW' | 'DENY' | 'BLOCK_HARD' | 'CONFIRM'

export interface EventRow {
  id: number
  event_id: string
  timestamp_ns: number
  session_id: string
  agent_id: string
  event_type: string
  verdict: Verdict
  rule_id: string
  rule_version: string
  reason: string
  action: Record<string, unknown>
}

export interface HealthSnapshot {
  status: string
  uptime: string
  started_at: string
  event_count: number
  wal_bytes: number
  journal_mode: string
  synchronous_mode: string
  observer_mode: string
  socket_path: string
  policy_id: string
  policy_hash: string
}

export function verdictColor(v: Verdict): string {
  switch (v) {
    case 'ALLOW':      return 'var(--green)'
    case 'DENY':       return 'var(--yellow)'
    case 'BLOCK_HARD': return 'var(--red)'
    case 'CONFIRM':    return 'var(--blue)'
    default:           return 'var(--muted)'
  }
}

export function tsToTime(ns: number): string {
  return new Date(ns / 1_000_000).toLocaleTimeString('en-US', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

export function tsToDateTime(ns: number): string {
  return new Date(ns / 1_000_000).toLocaleString('en-US', {
    hour12: false,
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}
