# Agent Telemetry Design

**Date:** 2026-02-27
**Status:** Approved
**Scope:** Cognitive telemetry for AI agents — LLM call capture, metrics store, console integration

---

## 1. Problem Statement

The existing enforcement pipeline captures what agents *try to do* at the OS boundary (exec, file_open, net_connect) and issues verdicts. It has no visibility into *why* — the LLM reasoning, tool call sequence, token usage, or system prompt in effect at the time of an enforcement event.

A previous build (ACF_Pipeline) proved the event schema and capture approach. Its failure mode was SSE streaming reassembly at the HTTP proxy layer — tool call arguments arrived as partial chunks and were sometimes missed. This design fixes that by intercepting at the Python `httpx` layer (in-process), where full chunk reassembly is straightforward.

**Three telemetry dimensions:**
1. **Cognitive telemetry** — LLM calls: system prompts, messages, tool calls, token usage, response text
2. **Agent health** — SDK-side latency, connection errors, seq_no gaps
3. **Session lifecycle** — enriched session context: model, provider, SDK version, aggregate token/tool counts

---

## 2. Architecture

```
AGENT PROCESS
│
├── sitecustomize.py  (injected via PYTHONPATH, zero agent code changes)
│   ├── patches httpx.Client + httpx.AsyncClient
│   └── patches subprocess/open/socket (existing enforcement path)
│
├── httpx interceptor (sdk/python/telemetry.py)
│   ├── captures: session_start, turn_start, tool_call,
│   │             api_response_meta, turn_complete, session_end
│   ├── reassembles SSE streaming chunks in-process (provider-specific parsers)
│   └── sends JSON fire-and-forget to /tmp/agent-edr-telem.sock (non-blocking)
│
└── EnforcerClient (existing, unchanged)
    └── sends enforcement events to /tmp/agent-edr.sock (blocking, waits for verdict)

ENFORCER DAEMON
├── /tmp/agent-edr.sock        → enforcement IPC (existing, blocking)
├── /tmp/agent-edr-telem.sock  → telemetry IPC (new, fire-and-forget)
│
├── Policy engine (existing)           → events.db
└── Telemetry ingestor (new goroutine) → metrics.db

metrics.db  (separate SQLite, WAL mode)
├── llm_sessions    one row per agent session
├── llm_turns       one row per LLM API call
├── llm_tool_calls  one row per tool call within a turn
└── llm_health      SDK-side operational telemetry
```

**Critical constraints:**
- Telemetry socket is non-blocking — fire-and-forget, no verdict, no wait
- If telemetry socket is down, agent continues silently — enforcement unaffected
- Telemetry ingestor never touches policy engine, session manager, or events.db
- metrics.db is append-only WAL for health/session rows; turns use UPDATE (operational data, not security evidence — INV-10 applies only to events.db)

---

## 3. Activation

The enforcer launcher sets `PYTHONPATH` to include `sdk/python/` before starting the agent process. Python automatically executes `sitecustomize.py` at interpreter startup — before any agent code runs, before any imports.

```bash
PYTHONPATH=/opt/agent-edr/sdk/python:$PYTHONPATH python3 agent.py
```

No agent code changes required.

---

## 4. Event Schema

All events are JSON, sent over the telemetry socket.

### 4.1 `session_start`
```json
{
  "type": "session_start",
  "ts": "<iso8601>",
  "session_id": "<uuid>",
  "agent_id": "<string>",
  "model": "claude-sonnet-4-6",
  "provider": "anthropic | openai | azure-openai | google | unknown",
  "sdk_version": "0.40.0",
  "httpx_version": "0.27.0"
}
```

### 4.2 `turn_start`
Emitted when httpx sees a POST to the LLM API, before the response arrives.
```json
{
  "type": "turn_start",
  "ts": "<iso8601>",
  "session_id": "<uuid>",
  "turn_id": "<uuid>",
  "turn_number": 3,
  "model": "claude-sonnet-4-6",
  "provider": "anthropic",
  "system_prompt": "<full text>",
  "system_prompt_hash": "<sha256>",
  "messages": "<full array>",
  "message_count": 6,
  "tools_declared": ["bash", "read_file"],
  "tools_count": 2,
  "tool_choice": "auto",
  "temperature": null,
  "max_tokens": 8192,
  "thinking_budget": null,
  "stream": true
}
```

### 4.3 `api_response_meta`
Emitted after full response is reassembled (including all streaming chunks).
```json
{
  "type": "api_response_meta",
  "ts": "<iso8601>",
  "session_id": "<uuid>",
  "turn_id": "<uuid>",
  "turn_number": 3,
  "model": "claude-sonnet-4-6",
  "provider": "anthropic",
  "input_tokens": 4821,
  "output_tokens": 312,
  "cache_read_tokens": 4200,
  "cache_write_tokens": 0,
  "stop_reason": "tool_use",
  "api_duration_ms": 1840,
  "first_chunk_ms": 220,
  "chunks_received": 47,
  "block_counts": { "thinking": 0, "tool_use": 2, "text": 1 },
  "thinking_text": "<full text if present>",
  "final_response_text": "<full text>"
}
```

### 4.4 `tool_call`
One event per tool call, emitted after full reassembly from SSE chunks.
```json
{
  "type": "tool_call",
  "ts": "<iso8601>",
  "session_id": "<uuid>",
  "turn_id": "<uuid>",
  "turn_number": 3,
  "iteration": 0,
  "tool_call_id": "toolu_012kGe6mDg9M5a2rq2HoPamM",
  "tool_name": "bash",
  "tool_input": { "command": "ls /etc" },
  "tool_input_hash": "<sha256 of serialized input>"
}
```

### 4.5 `turn_complete`
Emitted after the agent has processed tool results and the turn ends.
```json
{
  "type": "turn_complete",
  "ts": "<iso8601>",
  "session_id": "<uuid>",
  "turn_id": "<uuid>",
  "turn_number": 3,
  "duration_ms": 3240,
  "total_tool_calls": 2,
  "total_thinking_blocks": 0,
  "final_response_text": "<full text>",
  "final_response_length": 847
}
```

### 4.6 `llm_health`
SDK-side operational telemetry.
```json
{
  "type": "llm_health",
  "ts": "<iso8601>",
  "session_id": "<uuid>",
  "event": "telem_socket_error | enforcer_latency_exceeded | seq_no_gap",
  "detail": "<string>",
  "value_ms": 340
}
```

### 4.7 `session_end`
```json
{
  "type": "session_end",
  "ts": "<iso8601>",
  "session_id": "<uuid>",
  "total_turns": 12,
  "total_tool_calls": 34,
  "total_input_tokens": 48210,
  "total_output_tokens": 6840,
  "duration_ms": 184200
}
```

---

## 5. metrics.db Schema

```sql
CREATE TABLE llm_sessions (
  id                      INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id              TEXT NOT NULL UNIQUE,
  agent_id                TEXT NOT NULL,
  model                   TEXT NOT NULL,
  provider                TEXT NOT NULL,
  sdk_version             TEXT NOT NULL,
  started_at_ns           INTEGER NOT NULL,
  ended_at_ns             INTEGER,
  total_turns             INTEGER DEFAULT 0,
  total_tool_calls        INTEGER DEFAULT 0,
  total_input_tokens      INTEGER DEFAULT 0,
  total_output_tokens     INTEGER DEFAULT 0,
  total_cache_read_tokens INTEGER DEFAULT 0,
  duration_ms             INTEGER
);

CREATE TABLE llm_turns (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id          TEXT NOT NULL,
  turn_id             TEXT NOT NULL UNIQUE,
  turn_number         INTEGER NOT NULL,
  model               TEXT NOT NULL,
  provider            TEXT NOT NULL,
  system_prompt_hash  TEXT,
  message_count       INTEGER,
  tools_declared      TEXT,        -- JSON array
  tool_choice         TEXT,
  temperature         REAL,
  max_tokens          INTEGER,
  thinking_budget     INTEGER,
  stream              INTEGER,     -- bool
  input_tokens        INTEGER,
  output_tokens       INTEGER,
  cache_read_tokens   INTEGER,
  cache_write_tokens  INTEGER,
  stop_reason         TEXT,
  api_duration_ms     INTEGER,
  first_chunk_ms      INTEGER,
  chunks_received     INTEGER,
  tool_call_count     INTEGER DEFAULT 0,
  thinking_blocks     INTEGER DEFAULT 0,
  final_response_text TEXT,
  started_at_ns       INTEGER NOT NULL,
  ended_at_ns         INTEGER
);

CREATE TABLE llm_tool_calls (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id      TEXT NOT NULL,
  turn_id         TEXT NOT NULL,
  turn_number     INTEGER NOT NULL,
  iteration       INTEGER NOT NULL,
  tool_call_id    TEXT NOT NULL,
  tool_name       TEXT NOT NULL,
  tool_input_json TEXT NOT NULL,
  tool_input_hash TEXT NOT NULL,
  ts_ns           INTEGER NOT NULL
);

CREATE TABLE llm_health (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id  TEXT NOT NULL,
  ts_ns       INTEGER NOT NULL,
  event       TEXT NOT NULL,
  detail      TEXT,
  value_ms    INTEGER
);

CREATE INDEX idx_turns_session  ON llm_turns(session_id);
CREATE INDEX idx_tools_session  ON llm_tool_calls(session_id);
CREATE INDEX idx_tools_turn     ON llm_tool_calls(turn_id);
CREATE INDEX idx_health_session ON llm_health(session_id);
```

---

## 6. Implementation Components

Five components, in dependency order:

| # | Component | Language | Description |
|---|---|---|---|
| 1 | `enforcer/telemetry/store.go` | Go | metrics.db open, schema creation, insert/update methods |
| 2 | `enforcer/telemetry/ingestor.go` | Go | Telemetry Unix socket, JSON dispatch, write to MetricsStore |
| 3 | `sdk/python/telemetry.py` | Python | HttpxInterceptor, SSE parsers (Anthropic + OpenAI), TelemetrySocket |
| 4 | `sdk/python/sitecustomize.py` | Python | Auto-injection entrypoint, patches httpx at startup |
| 5 | `enforcer/main.go` (extend) | Go | Start ingestor goroutine, pass MetricsStore to console |

---

## 7. Provider Detection

Detected from the request URL:

| URL pattern | Provider |
|---|---|
| `api.anthropic.com` | `anthropic` |
| `api.openai.com` | `openai` |
| `*.openai.azure.com` | `azure-openai` |
| `generativelanguage.googleapis.com` | `google` |
| anything else | `unknown` (still captured) |

---

## 8. SSE Streaming Reassembly

**Root cause of ACF proxy failure:** tool call arguments arrive as partial `content_block_delta` chunks. The proxy emitted on each chunk rather than waiting for `content_block_stop`.

**Fix:** in-process accumulation per content block index.

**Anthropic:** accumulate `content_block_delta` events keyed by `index` until `content_block_stop`. Emit `tool_call` only then.

**OpenAI:** accumulate `delta.tool_calls[n].function.arguments` per index until `finish_reason` arrives. Emit all tool calls then.

Both parsers maintain a turn-local buffer cleared on `session_end` or process exit.

---

## 9. Console Integration

### CLI commands

```bash
agentedr sessions                        # list recent sessions with summary
agentedr session <id>                    # full session detail
agentedr session <id> tools              # all tool calls in order
agentedr session <id> timeline           # correlated LLM + enforcement view
agentedr sessions --prompt-drift         # sessions where system prompt hash changed
agentedr sessions --alerts               # sessions with DENY/BLOCK_HARD + LLM context
```

### Timeline view (key forensic output)

Cross-store join of `llm_turns`/`llm_tool_calls` (metrics.db) with `events` (events.db) by `session_id` + timestamp:

```
00:00.000  turn_start    turn=1  model=claude-sonnet-4-6  messages=1
00:01.840  tool_call     bash    {"command": "ls /etc"}
00:01.841  [ENFORCE]     exec    /bin/ls  → ALLOW
00:03.200  tool_call     bash    {"command": "cat /etc/passwd"}
00:03.201  [ENFORCE]     file_open  /etc/passwd  → DENY  rule=deny-secret-path-read
00:03.202  turn_complete turn=1  duration=3200ms  tokens_in=4821  tokens_out=312
```

### HTTP API additions

```
GET /api/sessions
GET /api/sessions/:id
GET /api/sessions/:id/turns
GET /api/sessions/:id/tools
GET /api/sessions/:id/timeline
GET /api/metrics/summary
```

---

## 10. Failure Modes

| Failure | Behavior |
|---|---|
| Telemetry socket down | Log to stderr once, drop telemetry, enforcement continues |
| metrics.db locked | Ingestor queues up to 1000 events in memory, drops oldest |
| httpx not installed | sitecustomize skips patching silently |
| Agent uses requests/aiohttp | Not captured — documented limitation |
| Partial SSE stream on disconnect | Turn buffer discarded, health event emitted |
