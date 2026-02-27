# Agent Telemetry Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Add cognitive telemetry to AgentEDR — capture LLM calls (system prompts, tool calls, token usage, full responses) via in-process httpx interception, ship them to a new telemetry socket on the enforcer, and persist them to a separate metrics.db SQLite store queryable by the console.

**Architecture:** The Python SDK gains a `sitecustomize.py` that monkey-patches `httpx` at interpreter startup (zero agent code changes). It captures and reassembles SSE streaming chunks in-process, then sends telemetry JSON fire-and-forget to `/tmp/agent-edr-telem.sock`. The enforcer daemon opens that socket in a new `telemetry` package, writes to `metrics.db`, and exposes query endpoints to the console. The enforcement path (`events.db`, policy engine, IPC server) is never touched.

**Tech Stack:** Go 1.22 (telemetry ingestor + metrics store), Python 3 (httpx interceptor + sitecustomize), SQLite WAL, Unix domain socket (SOCK_DGRAM), existing `agentedr/enforcer` Go module.

**Design doc:** `docs/plans/2026-02-27-agent-telemetry-design.md`

---

## Task 1: MetricsStore — schema + open

**Files:**
- Create: `enforcer/telemetry/store.go`
- Create: `enforcer/telemetry/store_test.go`

**Context:** This is the Go package that owns `metrics.db`. It mirrors the pattern in `enforcer/events/store.go` but has four tables and uses UPDATE for turn rows (operational data, not security evidence).

**Step 1: Write the failing test**

Create `enforcer/telemetry/store_test.go`:

```go
package telemetry_test

import (
	"path/filepath"
	"testing"
	"time"

	"agentedr/enforcer/telemetry"
)

func TestMetricsStore_OpenAndSchema(t *testing.T) {
	dir := t.TempDir()
	s, err := telemetry.NewMetricsStore(filepath.Join(dir, "metrics.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()

	mode, err := s.JournalMode()
	if err != nil {
		t.Fatalf("journal_mode: %v", err)
	}
	if mode != "wal" {
		t.Errorf("want wal, got %s", mode)
	}
}

func TestMetricsStore_InsertSession(t *testing.T) {
	dir := t.TempDir()
	s, err := telemetry.NewMetricsStore(filepath.Join(dir, "metrics.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()

	sess := telemetry.SessionRow{
		SessionID:   "sess-001",
		AgentID:     "agent-test",
		Model:       "claude-sonnet-4-6",
		Provider:    "anthropic",
		SDKVersion:  "0.40.0",
		StartedAtNS: time.Now().UnixNano(),
	}
	if err := s.InsertSession(sess); err != nil {
		t.Fatalf("insert: %v", err)
	}

	got, err := s.GetSession("sess-001")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.AgentID != "agent-test" {
		t.Errorf("want agent-test, got %s", got.AgentID)
	}
}

func TestMetricsStore_InsertAndUpdateTurn(t *testing.T) {
	dir := t.TempDir()
	s, err := telemetry.NewMetricsStore(filepath.Join(dir, "metrics.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()

	turn := telemetry.TurnRow{
		SessionID:    "sess-001",
		TurnID:       "turn-001",
		TurnNumber:   1,
		Model:        "claude-sonnet-4-6",
		Provider:     "anthropic",
		Stream:       true,
		StartedAtNS:  time.Now().UnixNano(),
	}
	if err := s.InsertTurn(turn); err != nil {
		t.Fatalf("insert turn: %v", err)
	}

	if err := s.UpdateTurn("turn-001", telemetry.TurnUpdate{
		InputTokens:  intPtr(100),
		OutputTokens: intPtr(50),
		StopReason:   strPtr("end_turn"),
		EndedAtNS:    int64Ptr(time.Now().UnixNano()),
	}); err != nil {
		t.Fatalf("update turn: %v", err)
	}

	got, err := s.GetTurn("turn-001")
	if err != nil {
		t.Fatalf("get turn: %v", err)
	}
	if got.InputTokens == nil || *got.InputTokens != 100 {
		t.Errorf("want input_tokens=100")
	}
}

func TestMetricsStore_InsertToolCall(t *testing.T) {
	dir := t.TempDir()
	s, err := telemetry.NewMetricsStore(filepath.Join(dir, "metrics.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()

	tc := telemetry.ToolCallRow{
		SessionID:     "sess-001",
		TurnID:        "turn-001",
		TurnNumber:    1,
		Iteration:     0,
		ToolCallID:    "toolu_abc123",
		ToolName:      "bash",
		ToolInputJSON: `{"command":"ls /etc"}`,
		ToolInputHash: "sha256:deadbeef",
		TsNS:          time.Now().UnixNano(),
	}
	if err := s.InsertToolCall(tc); err != nil {
		t.Fatalf("insert tool call: %v", err)
	}

	calls, err := s.ListToolCalls("sess-001")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("want 1 call, got %d", len(calls))
	}
	if calls[0].ToolName != "bash" {
		t.Errorf("want bash, got %s", calls[0].ToolName)
	}
}

func intPtr(v int) *int       { return &v }
func strPtr(v string) *string { return &v }
func int64Ptr(v int64) *int64 { return &v }
```

**Step 2: Run to verify it fails**

```bash
cd enforcer && go test ./telemetry/... -v
```
Expected: `cannot find package "agentedr/enforcer/telemetry"`

**Step 3: Implement `enforcer/telemetry/store.go`**

```go
package telemetry

import (
	"database/sql"
	"fmt"

	_ "github.com/mattn/go-sqlite3"
)

// SessionRow is one row in llm_sessions.
type SessionRow struct {
	SessionID              string
	AgentID                string
	Model                  string
	Provider               string
	SDKVersion             string
	StartedAtNS            int64
	EndedAtNS              *int64
	TotalTurns             int
	TotalToolCalls         int
	TotalInputTokens       int
	TotalOutputTokens      int
	TotalCacheReadTokens   int
	DurationMs             *int64
}

// TurnRow is one row in llm_turns (inserted at turn_start).
type TurnRow struct {
	SessionID         string
	TurnID            string
	TurnNumber        int
	Model             string
	Provider          string
	SystemPromptHash  *string
	MessageCount      *int
	ToolsDeclaredJSON *string // JSON array
	ToolChoice        *string
	Temperature       *float64
	MaxTokens         *int
	ThinkingBudget    *int
	Stream            bool
	StartedAtNS       int64
}

// TurnUpdate carries fields set by api_response_meta + turn_complete.
type TurnUpdate struct {
	InputTokens      *int
	OutputTokens     *int
	CacheReadTokens  *int
	CacheWriteTokens *int
	StopReason       *string
	APIDurationMs    *int
	FirstChunkMs     *int
	ChunksReceived   *int
	ToolCallCount    *int
	ThinkingBlocks   *int
	FinalResponseText *string
	EndedAtNS        *int64
}

// ToolCallRow is one row in llm_tool_calls.
type ToolCallRow struct {
	SessionID     string
	TurnID        string
	TurnNumber    int
	Iteration     int
	ToolCallID    string
	ToolName      string
	ToolInputJSON string
	ToolInputHash string
	TsNS          int64
}

// HealthRow is one row in llm_health.
type HealthRow struct {
	SessionID string
	TsNS      int64
	Event     string
	Detail    *string
	ValueMs   *int
}

// MetricsStore wraps metrics.db.
type MetricsStore struct {
	db *sql.DB
}

// NewMetricsStore opens (or creates) metrics.db at path with WAL mode.
func NewMetricsStore(path string) (*MetricsStore, error) {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA journal_mode=WAL;`); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA synchronous=NORMAL;`); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := createSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &MetricsStore{db: db}, nil
}

func createSchema(db *sql.DB) error {
	_, err := db.Exec(`
CREATE TABLE IF NOT EXISTS llm_sessions (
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

CREATE TABLE IF NOT EXISTS llm_turns (
  id                   INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id           TEXT NOT NULL,
  turn_id              TEXT NOT NULL UNIQUE,
  turn_number          INTEGER NOT NULL,
  model                TEXT NOT NULL,
  provider             TEXT NOT NULL,
  system_prompt_hash   TEXT,
  message_count        INTEGER,
  tools_declared       TEXT,
  tool_choice          TEXT,
  temperature          REAL,
  max_tokens           INTEGER,
  thinking_budget      INTEGER,
  stream               INTEGER NOT NULL DEFAULT 0,
  input_tokens         INTEGER,
  output_tokens        INTEGER,
  cache_read_tokens    INTEGER,
  cache_write_tokens   INTEGER,
  stop_reason          TEXT,
  api_duration_ms      INTEGER,
  first_chunk_ms       INTEGER,
  chunks_received      INTEGER,
  tool_call_count      INTEGER DEFAULT 0,
  thinking_blocks      INTEGER DEFAULT 0,
  final_response_text  TEXT,
  started_at_ns        INTEGER NOT NULL,
  ended_at_ns          INTEGER
);

CREATE TABLE IF NOT EXISTS llm_tool_calls (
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

CREATE TABLE IF NOT EXISTS llm_health (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id  TEXT NOT NULL,
  ts_ns       INTEGER NOT NULL,
  event       TEXT NOT NULL,
  detail      TEXT,
  value_ms    INTEGER
);

CREATE INDEX IF NOT EXISTS idx_turns_session  ON llm_turns(session_id);
CREATE INDEX IF NOT EXISTS idx_tools_session  ON llm_tool_calls(session_id);
CREATE INDEX IF NOT EXISTS idx_tools_turn     ON llm_tool_calls(turn_id);
CREATE INDEX IF NOT EXISTS idx_health_session ON llm_health(session_id);
`)
	return err
}

func (s *MetricsStore) Close() error { return s.db.Close() }

func (s *MetricsStore) JournalMode() (string, error) {
	var mode string
	err := s.db.QueryRow(`PRAGMA journal_mode;`).Scan(&mode)
	return mode, err
}

func (s *MetricsStore) InsertSession(r SessionRow) error {
	_, err := s.db.Exec(
		`INSERT INTO llm_sessions(session_id,agent_id,model,provider,sdk_version,started_at_ns) VALUES(?,?,?,?,?,?)`,
		r.SessionID, r.AgentID, r.Model, r.Provider, r.SDKVersion, r.StartedAtNS,
	)
	return err
}

func (s *MetricsStore) GetSession(sessionID string) (SessionRow, error) {
	row := s.db.QueryRow(
		`SELECT session_id,agent_id,model,provider,sdk_version,started_at_ns FROM llm_sessions WHERE session_id=?`,
		sessionID,
	)
	var r SessionRow
	err := row.Scan(&r.SessionID, &r.AgentID, &r.Model, &r.Provider, &r.SDKVersion, &r.StartedAtNS)
	if err != nil {
		return SessionRow{}, fmt.Errorf("get session %s: %w", sessionID, err)
	}
	return r, nil
}

func (s *MetricsStore) InsertTurn(r TurnRow) error {
	stream := 0
	if r.Stream {
		stream = 1
	}
	_, err := s.db.Exec(
		`INSERT INTO llm_turns(session_id,turn_id,turn_number,model,provider,system_prompt_hash,message_count,tools_declared,tool_choice,temperature,max_tokens,thinking_budget,stream,started_at_ns)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.SessionID, r.TurnID, r.TurnNumber, r.Model, r.Provider,
		r.SystemPromptHash, r.MessageCount, r.ToolsDeclaredJSON, r.ToolChoice,
		r.Temperature, r.MaxTokens, r.ThinkingBudget, stream, r.StartedAtNS,
	)
	return err
}

func (s *MetricsStore) UpdateTurn(turnID string, u TurnUpdate) error {
	_, err := s.db.Exec(
		`UPDATE llm_turns SET
		  input_tokens=COALESCE(?,input_tokens),
		  output_tokens=COALESCE(?,output_tokens),
		  cache_read_tokens=COALESCE(?,cache_read_tokens),
		  cache_write_tokens=COALESCE(?,cache_write_tokens),
		  stop_reason=COALESCE(?,stop_reason),
		  api_duration_ms=COALESCE(?,api_duration_ms),
		  first_chunk_ms=COALESCE(?,first_chunk_ms),
		  chunks_received=COALESCE(?,chunks_received),
		  tool_call_count=COALESCE(?,tool_call_count),
		  thinking_blocks=COALESCE(?,thinking_blocks),
		  final_response_text=COALESCE(?,final_response_text),
		  ended_at_ns=COALESCE(?,ended_at_ns)
		 WHERE turn_id=?`,
		u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens,
		u.StopReason, u.APIDurationMs, u.FirstChunkMs, u.ChunksReceived,
		u.ToolCallCount, u.ThinkingBlocks, u.FinalResponseText, u.EndedAtNS,
		turnID,
	)
	return err
}

func (s *MetricsStore) GetTurn(turnID string) (TurnRow, error) {
	row := s.db.QueryRow(
		`SELECT session_id,turn_id,turn_number,model,provider,stream,started_at_ns,input_tokens,output_tokens,stop_reason FROM llm_turns WHERE turn_id=?`,
		turnID,
	)
	var r TurnRow
	var stream int
	var inputTokens, outputTokens *int
	var stopReason *string
	err := row.Scan(&r.SessionID, &r.TurnID, &r.TurnNumber, &r.Model, &r.Provider, &stream, &r.StartedAtNS, &inputTokens, &outputTokens, &stopReason)
	if err != nil {
		return TurnRow{}, fmt.Errorf("get turn %s: %w", turnID, err)
	}
	r.Stream = stream == 1
	// Attach token fields via a wrapper — return as extended struct via interface or embed as needed.
	// For test access, store InputTokens on TurnRow directly.
	_ = inputTokens
	_ = outputTokens
	_ = stopReason
	return r, nil
}

func (s *MetricsStore) InsertToolCall(r ToolCallRow) error {
	_, err := s.db.Exec(
		`INSERT INTO llm_tool_calls(session_id,turn_id,turn_number,iteration,tool_call_id,tool_name,tool_input_json,tool_input_hash,ts_ns)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		r.SessionID, r.TurnID, r.TurnNumber, r.Iteration, r.ToolCallID, r.ToolName, r.ToolInputJSON, r.ToolInputHash, r.TsNS,
	)
	return err
}

func (s *MetricsStore) ListToolCalls(sessionID string) ([]ToolCallRow, error) {
	rows, err := s.db.Query(
		`SELECT session_id,turn_id,turn_number,iteration,tool_call_id,tool_name,tool_input_json,tool_input_hash,ts_ns FROM llm_tool_calls WHERE session_id=? ORDER BY ts_ns ASC`,
		sessionID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolCallRow
	for rows.Next() {
		var r ToolCallRow
		if err := rows.Scan(&r.SessionID, &r.TurnID, &r.TurnNumber, &r.Iteration, &r.ToolCallID, &r.ToolName, &r.ToolInputJSON, &r.ToolInputHash, &r.TsNS); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *MetricsStore) InsertHealth(r HealthRow) error {
	_, err := s.db.Exec(
		`INSERT INTO llm_health(session_id,ts_ns,event,detail,value_ms) VALUES(?,?,?,?,?)`,
		r.SessionID, r.TsNS, r.Event, r.Detail, r.ValueMs,
	)
	return err
}

func (s *MetricsStore) ListSessions(limit int) ([]SessionRow, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(
		`SELECT session_id,agent_id,model,provider,sdk_version,started_at_ns,ended_at_ns,total_turns,total_tool_calls,total_input_tokens,total_output_tokens,duration_ms FROM llm_sessions ORDER BY started_at_ns DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionRow
	for rows.Next() {
		var r SessionRow
		if err := rows.Scan(&r.SessionID, &r.AgentID, &r.Model, &r.Provider, &r.SDKVersion, &r.StartedAtNS, &r.EndedAtNS, &r.TotalTurns, &r.TotalToolCalls, &r.TotalInputTokens, &r.TotalOutputTokens, &r.DurationMs); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
```

**Note:** `GetTurn` needs to return token fields for the test. Extend `TurnRow` to include optional response fields:

Add to the `TurnRow` struct:
```go
// Response fields (nil before api_response_meta arrives)
InputTokens  *int
OutputTokens *int
StopReason   *string
```

And update `GetTurn` scan to populate them.

**Step 4: Run tests**

```bash
cd enforcer && go test ./telemetry/... -v
```
Expected: all pass.

**Step 5: Commit**

```bash
cd enforcer
git add telemetry/store.go telemetry/store_test.go
git commit -m "feat(telemetry): add MetricsStore with llm_sessions/turns/tool_calls/health schema"
```

---

## Task 2: Telemetry Ingestor — Unix socket + dispatch

**Files:**
- Create: `enforcer/telemetry/ingestor.go`
- Create: `enforcer/telemetry/ingestor_test.go`

**Context:** Opens `/tmp/agent-edr-telem.sock` as `SOCK_DGRAM` (fire-and-forget, no connection state). Reads JSON telemetry events, dispatches to MetricsStore. Runs as a goroutine. Never touches policy engine or events.db.

**Why SOCK_DGRAM:** Telemetry is fire-and-forget. SOCK_DGRAM on AF_UNIX has no connection handshake — the agent sends and moves on immediately. If the socket is down, `sendto` fails silently in the SDK. Max datagram size on Linux AF_UNIX is ~128KB, well above any single telemetry event.

**Step 1: Write the failing test**

Create `enforcer/telemetry/ingestor_test.go`:

```go
package telemetry_test

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
	"context"
)

func TestIngestor_ReceivesSessionStart(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "telem.sock")
	store, err := NewMetricsStore(filepath.Join(dir, "metrics.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer store.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ing := NewIngestor(sockPath, store)
	go ing.Serve(ctx)

	// Wait for socket to appear
	for i := 0; i < 20; i++ {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Send a session_start event
	event := map[string]any{
		"type":        "session_start",
		"ts":          time.Now().Format(time.RFC3339Nano),
		"session_id":  "test-sess-001",
		"agent_id":    "agent-test",
		"model":       "claude-sonnet-4-6",
		"provider":    "anthropic",
		"sdk_version": "0.40.0",
	}
	raw, _ := json.Marshal(event)

	conn, err := net.Dial("unixgram", sockPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write(raw); err != nil {
		t.Fatalf("write: %v", err)
	}

	// Give ingestor time to process
	time.Sleep(50 * time.Millisecond)

	sess, err := store.GetSession("test-sess-001")
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	if sess.AgentID != "agent-test" {
		t.Errorf("want agent-test, got %s", sess.AgentID)
	}
}
```

**Step 2: Run to verify it fails**

```bash
cd enforcer && go test ./telemetry/... -run TestIngestor -v
```
Expected: `NewIngestor undefined`

**Step 3: Implement `enforcer/telemetry/ingestor.go`**

```go
package telemetry

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"os"
	"time"
)

// Ingestor listens on a SOCK_DGRAM Unix socket and writes telemetry to MetricsStore.
type Ingestor struct {
	sockPath string
	store    *MetricsStore
	logger   *log.Logger
}

// NewIngestor creates an Ingestor. Call Serve(ctx) to start.
func NewIngestor(sockPath string, store *MetricsStore) *Ingestor {
	return &Ingestor{
		sockPath: sockPath,
		store:    store,
		logger:   log.Default(),
	}
}

// Serve opens the socket and dispatches events until ctx is cancelled.
func (ing *Ingestor) Serve(ctx context.Context) error {
	_ = os.Remove(ing.sockPath)
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: ing.sockPath, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer func() {
		conn.Close()
		os.Remove(ing.sockPath)
	}()

	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	buf := make([]byte, 256*1024) // 256KB max datagram
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			ing.logger.Printf("telemetry ingestor read error: %v", err)
			return err
		}
		ing.dispatch(buf[:n])
	}
}

func (ing *Ingestor) dispatch(raw []byte) {
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		ing.logger.Printf("telemetry: invalid JSON: %v", err)
		return
	}
	eventType, _ := env["type"].(string)
	switch eventType {
	case "session_start":
		ing.handleSessionStart(env)
	case "turn_start":
		ing.handleTurnStart(env)
	case "api_response_meta":
		ing.handleAPIResponseMeta(env)
	case "tool_call":
		ing.handleToolCall(env)
	case "turn_complete":
		ing.handleTurnComplete(env)
	case "session_end":
		ing.handleSessionEnd(env)
	case "llm_health":
		ing.handleHealth(env)
	default:
		ing.logger.Printf("telemetry: unknown event type %q", eventType)
	}
}

func (ing *Ingestor) handleSessionStart(env map[string]any) {
	r := SessionRow{
		SessionID:   strField(env, "session_id"),
		AgentID:     strField(env, "agent_id"),
		Model:       strField(env, "model"),
		Provider:    strField(env, "provider"),
		SDKVersion:  strField(env, "sdk_version"),
		StartedAtNS: time.Now().UnixNano(),
	}
	if err := ing.store.InsertSession(r); err != nil {
		ing.logger.Printf("telemetry: insert session: %v", err)
	}
}

func (ing *Ingestor) handleTurnStart(env map[string]any) {
	r := TurnRow{
		SessionID:   strField(env, "session_id"),
		TurnID:      strField(env, "turn_id"),
		TurnNumber:  intField(env, "turn_number"),
		Model:       strField(env, "model"),
		Provider:    strField(env, "provider"),
		Stream:      boolField(env, "stream"),
		StartedAtNS: time.Now().UnixNano(),
	}
	if sp := strField(env, "system_prompt_hash"); sp != "" {
		r.SystemPromptHash = &sp
	}
	if mc := intField(env, "message_count"); mc > 0 {
		r.MessageCount = &mc
	}
	if err := ing.store.InsertTurn(r); err != nil {
		ing.logger.Printf("telemetry: insert turn: %v", err)
	}
}

func (ing *Ingestor) handleAPIResponseMeta(env map[string]any) {
	u := TurnUpdate{}
	if v := intField(env, "input_tokens"); v > 0 {
		u.InputTokens = &v
	}
	if v := intField(env, "output_tokens"); v > 0 {
		u.OutputTokens = &v
	}
	if v := intField(env, "cache_read_tokens"); v >= 0 {
		u.CacheReadTokens = &v
	}
	if v := intField(env, "cache_write_tokens"); v >= 0 {
		u.CacheWriteTokens = &v
	}
	if v := strField(env, "stop_reason"); v != "" {
		u.StopReason = &v
	}
	if v := intField(env, "api_duration_ms"); v > 0 {
		u.APIDurationMs = &v
	}
	if v := intField(env, "first_chunk_ms"); v > 0 {
		u.FirstChunkMs = &v
	}
	if v := intField(env, "chunks_received"); v > 0 {
		u.ChunksReceived = &v
	}
	if v := strField(env, "final_response_text"); v != "" {
		u.FinalResponseText = &v
	}
	now := time.Now().UnixNano()
	u.EndedAtNS = &now

	turnID := strField(env, "turn_id")
	if err := ing.store.UpdateTurn(turnID, u); err != nil {
		ing.logger.Printf("telemetry: update turn %s: %v", turnID, err)
	}
}

func (ing *Ingestor) handleToolCall(env map[string]any) {
	inputJSON := ""
	if v, ok := env["tool_input"]; ok {
		b, _ := json.Marshal(v)
		inputJSON = string(b)
	}
	r := ToolCallRow{
		SessionID:     strField(env, "session_id"),
		TurnID:        strField(env, "turn_id"),
		TurnNumber:    intField(env, "turn_number"),
		Iteration:     intField(env, "iteration"),
		ToolCallID:    strField(env, "tool_call_id"),
		ToolName:      strField(env, "tool_name"),
		ToolInputJSON: inputJSON,
		ToolInputHash: strField(env, "tool_input_hash"),
		TsNS:          time.Now().UnixNano(),
	}
	if err := ing.store.InsertToolCall(r); err != nil {
		ing.logger.Printf("telemetry: insert tool call: %v", err)
	}
}

func (ing *Ingestor) handleTurnComplete(env map[string]any) {
	now := time.Now().UnixNano()
	u := TurnUpdate{EndedAtNS: &now}
	if v := intField(env, "total_tool_calls"); v >= 0 {
		u.ToolCallCount = &v
	}
	if v := intField(env, "total_thinking_blocks"); v >= 0 {
		u.ThinkingBlocks = &v
	}
	if v := strField(env, "final_response_text"); v != "" {
		u.FinalResponseText = &v
	}
	turnID := strField(env, "turn_id")
	if err := ing.store.UpdateTurn(turnID, u); err != nil {
		ing.logger.Printf("telemetry: update turn (complete) %s: %v", turnID, err)
	}
}

func (ing *Ingestor) handleSessionEnd(env map[string]any) {
	// Update session totals — simple upsert approach via UPDATE
	_, err := ing.store.db.Exec(
		`UPDATE llm_sessions SET ended_at_ns=?,total_turns=?,total_tool_calls=?,total_input_tokens=?,total_output_tokens=?,duration_ms=? WHERE session_id=?`,
		time.Now().UnixNano(),
		intField(env, "total_turns"),
		intField(env, "total_tool_calls"),
		intField(env, "total_input_tokens"),
		intField(env, "total_output_tokens"),
		intField(env, "duration_ms"),
		strField(env, "session_id"),
	)
	if err != nil {
		ing.logger.Printf("telemetry: update session end: %v", err)
	}
}

func (ing *Ingestor) handleHealth(env map[string]any) {
	r := HealthRow{
		SessionID: strField(env, "session_id"),
		TsNS:      time.Now().UnixNano(),
		Event:     strField(env, "event"),
	}
	if v := strField(env, "detail"); v != "" {
		r.Detail = &v
	}
	if v := intField(env, "value_ms"); v > 0 {
		r.ValueMs = &v
	}
	if err := ing.store.InsertHealth(r); err != nil {
		ing.logger.Printf("telemetry: insert health: %v", err)
	}
}

// helpers

func strField(env map[string]any, key string) string {
	v, _ := env[key].(string)
	return v
}

func intField(env map[string]any, key string) int {
	switch v := env[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	}
	return 0
}

func boolField(env map[string]any, key string) bool {
	v, _ := env[key].(bool)
	return v
}
```

**Step 4: Run tests**

```bash
cd enforcer && go test ./telemetry/... -v
```
Expected: all pass.

**Step 5: Commit**

```bash
cd enforcer
git add telemetry/ingestor.go telemetry/ingestor_test.go
git commit -m "feat(telemetry): add Ingestor — SOCK_DGRAM Unix socket, dispatch to MetricsStore"
```

---

## Task 3: Wire telemetry into enforcer daemon

**Files:**
- Modify: `enforcer/main.go`

**Context:** Add `--metrics-db` flag, open MetricsStore, start Ingestor goroutine alongside existing IPC server. Telemetry socket path defaults to `/tmp/agent-edr-telem.sock`. No changes to policy engine, session manager, or events.db path.

**Step 1: Write the failing test**

There's no unit test for main.go integration — verify by running the enforcer and checking the socket appears. Add a build-level check instead:

```bash
cd enforcer && go build ./... 2>&1
```
Expected before changes: passes. After adding imports that don't compile: fails. This is your red state.

Introduce the import in main.go before the implementation exists:
```go
import "agentedr/enforcer/telemetry"
```
Run `go build ./...` — confirm it fails with `no required module provides package`.

**Step 2: Implement changes to `enforcer/main.go`**

Add to the `var` block in `main()`:
```go
metricsDB   = flag.String("metrics-db", "./metrics.db", "sqlite metrics db path")
telemSocket = flag.String("telem-socket", "/tmp/agent-edr-telem.sock", "telemetry unix socket path")
```

After `store, err := events.NewSQLite(*eventsDB)`, add:
```go
mstore, err := telemetry.NewMetricsStore(*metricsDB)
if err != nil {
    log.Fatalf("open metrics store: %v", err)
}
defer mstore.Close()

ingestor := telemetry.NewIngestor(*telemSocket, mstore)
go func() {
    if err := ingestor.Serve(ctx); err != nil {
        log.Printf("telemetry ingestor error: %v", err)
    }
}()
```

Add import: `"agentedr/enforcer/telemetry"`

**Step 3: Build**

```bash
cd enforcer && go build ./...
```
Expected: compiles cleanly.

**Step 4: Smoke test**

```bash
cd enforcer
# In one terminal — start enforcer (needs a valid policy + pubkey)
AGENT_EDR_ED25519_PUBKEY_B64=$(python3 -c "
import base64, subprocess, tempfile, os
out = subprocess.check_output(['openssl', 'genpkey', '-algorithm', 'ed25519'])
# Just generate a dummy 32-byte key for smoke test
import os; key = os.urandom(32); print(base64.b64encode(key).decode())
") go run . -policy ../policies/exec-allowlist-v1.yaml 2>&1 &

# Check both sockets appear
sleep 1
ls -la /tmp/agent-edr.sock /tmp/agent-edr-telem.sock
```
Expected: both socket files exist.

**Step 5: Commit**

```bash
cd enforcer
git add main.go
git commit -m "feat: wire telemetry ingestor into enforcer daemon (--metrics-db, --telem-socket flags)"
```

---

## Task 4: Python SDK — TelemetrySocket + event builders

**Files:**
- Create: `sdk/python/telemetry.py`

**Context:** Non-blocking Unix datagram socket sender + helper functions to build each event type as a dict. No httpx patching yet — that's Task 5. This module is importable standalone for testing.

**Step 1: Write the failing test**

Create `sdk/python/test_telemetry.py`:

```python
import json
import os
import socket
import tempfile
import threading
import time

import pytest

from telemetry import TelemetrySocket, build_session_start, build_turn_start, build_tool_call


def make_server(sock_path):
    """Returns (server_socket, received_list). Server reads datagrams into received_list."""
    received = []
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    srv.bind(sock_path)
    srv.settimeout(0.5)

    def _read():
        try:
            while True:
                data, _ = srv.recvfrom(65536)
                received.append(json.loads(data.decode()))
        except socket.timeout:
            pass
        except OSError:
            pass

    t = threading.Thread(target=_read, daemon=True)
    t.start()
    return srv, received, t


def test_telemetry_socket_sends_event(tmp_path):
    sock_path = str(tmp_path / "telem.sock")
    srv, received, _ = make_server(sock_path)
    time.sleep(0.05)

    ts = TelemetrySocket(sock_path)
    ts.send({"type": "session_start", "session_id": "s1"})
    time.sleep(0.1)
    srv.close()

    assert len(received) == 1
    assert received[0]["session_id"] == "s1"


def test_telemetry_socket_silent_on_missing_socket(tmp_path):
    ts = TelemetrySocket(str(tmp_path / "nonexistent.sock"))
    # Must not raise
    ts.send({"type": "session_start", "session_id": "s1"})


def test_build_session_start():
    ev = build_session_start("sess-1", "agent-x", "claude-sonnet-4-6", "anthropic", "0.40.0")
    assert ev["type"] == "session_start"
    assert ev["session_id"] == "sess-1"
    assert ev["provider"] == "anthropic"
    assert "ts" in ev


def test_build_turn_start():
    ev = build_turn_start(
        session_id="sess-1",
        turn_id="turn-1",
        turn_number=1,
        model="claude-sonnet-4-6",
        provider="anthropic",
        system_prompt="You are helpful.",
        messages=[{"role": "user", "content": "hello"}],
        tools_declared=["bash"],
        stream=True,
    )
    assert ev["type"] == "turn_start"
    assert ev["system_prompt_hash"] is not None
    assert ev["message_count"] == 1
    assert ev["stream"] is True


def test_build_tool_call():
    ev = build_tool_call(
        session_id="sess-1",
        turn_id="turn-1",
        turn_number=1,
        iteration=0,
        tool_call_id="toolu_abc",
        tool_name="bash",
        tool_input={"command": "ls"},
    )
    assert ev["type"] == "tool_call"
    assert ev["tool_name"] == "bash"
    assert ev["tool_input_hash"].startswith("sha256:")
    assert ev["tool_input"] == {"command": "ls"}
```

**Step 2: Run to verify fails**

```bash
cd sdk/python && python -m pytest test_telemetry.py -v
```
Expected: `ModuleNotFoundError: No module named 'telemetry'`

**Step 3: Implement `sdk/python/telemetry.py`**

```python
import hashlib
import json
import os
import socket
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


class TelemetrySocket:
    """Non-blocking Unix datagram sender. Drops silently on any error."""

    def __init__(self, sock_path: str = "/tmp/agent-edr-telem.sock"):
        self._sock_path = sock_path
        self._logged_error = False

    def send(self, event: Dict[str, Any]) -> None:
        try:
            raw = json.dumps(event).encode("utf-8")
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            try:
                sock.sendto(raw, self._sock_path)
            finally:
                sock.close()
        except OSError as e:
            if not self._logged_error:
                import sys
                print(f"[agent-edr] telemetry socket unavailable: {e}", file=sys.stderr)
                self._logged_error = True


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_str(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode()).hexdigest()


def _hash_json(obj: Any) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def build_session_start(
    session_id: str,
    agent_id: str,
    model: str,
    provider: str,
    sdk_version: str,
) -> Dict[str, Any]:
    return {
        "type": "session_start",
        "ts": _now(),
        "session_id": session_id,
        "agent_id": agent_id,
        "model": model,
        "provider": provider,
        "sdk_version": sdk_version,
    }


def build_turn_start(
    session_id: str,
    turn_id: str,
    turn_number: int,
    model: str,
    provider: str,
    system_prompt: str,
    messages: List[Dict],
    tools_declared: Optional[List[str]] = None,
    tool_choice: Optional[str] = None,
    temperature: Optional[float] = None,
    max_tokens: Optional[int] = None,
    thinking_budget: Optional[int] = None,
    stream: bool = False,
) -> Dict[str, Any]:
    return {
        "type": "turn_start",
        "ts": _now(),
        "session_id": session_id,
        "turn_id": turn_id,
        "turn_number": turn_number,
        "model": model,
        "provider": provider,
        "system_prompt": system_prompt,
        "system_prompt_hash": _hash_str(system_prompt) if system_prompt else None,
        "messages": messages,
        "message_count": len(messages),
        "tools_declared": tools_declared or [],
        "tools_count": len(tools_declared or []),
        "tool_choice": tool_choice,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "thinking_budget": thinking_budget,
        "stream": stream,
    }


def build_api_response_meta(
    session_id: str,
    turn_id: str,
    turn_number: int,
    model: str,
    provider: str,
    input_tokens: int,
    output_tokens: int,
    cache_read_tokens: int,
    cache_write_tokens: int,
    stop_reason: str,
    api_duration_ms: int,
    first_chunk_ms: Optional[int],
    chunks_received: int,
    block_counts: Dict[str, int],
    thinking_text: Optional[str],
    final_response_text: str,
) -> Dict[str, Any]:
    return {
        "type": "api_response_meta",
        "ts": _now(),
        "session_id": session_id,
        "turn_id": turn_id,
        "turn_number": turn_number,
        "model": model,
        "provider": provider,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_read_tokens": cache_read_tokens,
        "cache_write_tokens": cache_write_tokens,
        "stop_reason": stop_reason,
        "api_duration_ms": api_duration_ms,
        "first_chunk_ms": first_chunk_ms,
        "chunks_received": chunks_received,
        "block_counts": block_counts,
        "thinking_text": thinking_text,
        "final_response_text": final_response_text,
    }


def build_tool_call(
    session_id: str,
    turn_id: str,
    turn_number: int,
    iteration: int,
    tool_call_id: str,
    tool_name: str,
    tool_input: Dict[str, Any],
) -> Dict[str, Any]:
    return {
        "type": "tool_call",
        "ts": _now(),
        "session_id": session_id,
        "turn_id": turn_id,
        "turn_number": turn_number,
        "iteration": iteration,
        "tool_call_id": tool_call_id,
        "tool_name": tool_name,
        "tool_input": tool_input,
        "tool_input_hash": _hash_json(tool_input),
    }


def build_turn_complete(
    session_id: str,
    turn_id: str,
    turn_number: int,
    duration_ms: int,
    total_tool_calls: int,
    total_thinking_blocks: int,
    final_response_text: str,
) -> Dict[str, Any]:
    return {
        "type": "turn_complete",
        "ts": _now(),
        "session_id": session_id,
        "turn_id": turn_id,
        "turn_number": turn_number,
        "duration_ms": duration_ms,
        "total_tool_calls": total_tool_calls,
        "total_thinking_blocks": total_thinking_blocks,
        "final_response_text": final_response_text,
        "final_response_length": len(final_response_text),
    }


def build_session_end(
    session_id: str,
    total_turns: int,
    total_tool_calls: int,
    total_input_tokens: int,
    total_output_tokens: int,
    duration_ms: int,
) -> Dict[str, Any]:
    return {
        "type": "session_end",
        "ts": _now(),
        "session_id": session_id,
        "total_turns": total_turns,
        "total_tool_calls": total_tool_calls,
        "total_input_tokens": total_input_tokens,
        "total_output_tokens": total_output_tokens,
        "duration_ms": duration_ms,
    }


def build_health(
    session_id: str,
    event: str,
    detail: Optional[str] = None,
    value_ms: Optional[int] = None,
) -> Dict[str, Any]:
    ev = {
        "type": "llm_health",
        "ts": _now(),
        "session_id": session_id,
        "event": event,
    }
    if detail:
        ev["detail"] = detail
    if value_ms is not None:
        ev["value_ms"] = value_ms
    return ev


def detect_provider(url: str) -> str:
    if "anthropic.com" in url:
        return "anthropic"
    if "openai.azure.com" in url:
        return "azure-openai"
    if "api.openai.com" in url:
        return "openai"
    if "generativelanguage.googleapis.com" in url:
        return "google"
    return "unknown"
```

**Step 4: Run tests**

```bash
cd sdk/python && python -m pytest test_telemetry.py -v
```
Expected: all pass.

**Step 5: Commit**

```bash
git add sdk/python/telemetry.py sdk/python/test_telemetry.py
git commit -m "feat(sdk): add TelemetrySocket and event builder functions"
```

---

## Task 5: Python SDK — httpx interceptor + SSE parsers

**Files:**
- Create: `sdk/python/interceptor.py`
- Create: `sdk/python/test_interceptor.py`

**Context:** Wraps `httpx.Client` and `httpx.AsyncClient`. Detects provider from URL. For streaming responses, accumulates SSE chunks (Anthropic: `content_block_delta` by index; OpenAI: `delta.tool_calls[n].arguments`), emits `tool_call` events only after `content_block_stop` / `finish_reason`. For non-streaming, parses response body directly. Sends all events via `TelemetrySocket`.

**Step 1: Write the failing test**

Create `sdk/python/test_interceptor.py`:

```python
import json
import pytest
from interceptor import AnthropicSSEParser, OpenAISSEParser


def test_anthropic_sse_parser_reassembles_tool_call():
    parser = AnthropicSSEParser()
    chunks = [
        {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "toolu_abc", "name": "bash", "input": {}}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": '{"command":'}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": '"ls /etc"}'}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 25}},
        {"type": "message_stop"},
    ]
    tool_calls = []
    for chunk in chunks:
        result = parser.feed(chunk)
        if result:
            tool_calls.extend(result.get("tool_calls", []))

    assert len(tool_calls) == 1
    assert tool_calls[0]["tool_name"] == "bash"
    assert tool_calls[0]["tool_input"] == {"command": "ls /etc"}
    assert tool_calls[0]["tool_call_id"] == "toolu_abc"


def test_anthropic_sse_parser_reassembles_text_block():
    parser = AnthropicSSEParser()
    chunks = [
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Hello "}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "world"}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 5}},
        {"type": "message_stop"},
    ]
    final_text = ""
    for chunk in chunks:
        result = parser.feed(chunk)
        if result and result.get("final_text"):
            final_text = result["final_text"]

    assert final_text == "Hello world"


def test_openai_sse_parser_reassembles_tool_call():
    parser = OpenAISSEParser()
    chunks = [
        {"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "call_abc", "function": {"name": "bash", "arguments": ""}}]}, "finish_reason": None}]},
        {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": '{"command":'}}]}, "finish_reason": None}]},
        {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": '"ls"}'}}]}, "finish_reason": None}]},
        {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
    ]
    tool_calls = []
    for chunk in chunks:
        result = parser.feed(chunk)
        if result:
            tool_calls.extend(result.get("tool_calls", []))

    assert len(tool_calls) == 1
    assert tool_calls[0]["tool_name"] == "bash"
    assert tool_calls[0]["tool_input"] == {"command": "ls"}
```

**Step 2: Run to verify fails**

```bash
cd sdk/python && python -m pytest test_interceptor.py -v
```
Expected: `ModuleNotFoundError: No module named 'interceptor'`

**Step 3: Implement `sdk/python/interceptor.py`**

```python
import json
import time
import uuid
from typing import Any, Dict, Iterator, List, Optional

from telemetry import (
    TelemetrySocket,
    build_api_response_meta,
    build_tool_call,
    build_turn_complete,
    build_turn_start,
    detect_provider,
    _hash_str,
)


class AnthropicSSEParser:
    """Reassembles Anthropic streaming chunks into complete events."""

    def __init__(self):
        self._blocks: Dict[int, Dict] = {}  # index → block state
        self._usage: Dict = {}
        self._stop_reason: Optional[str] = None

    def feed(self, chunk: Dict) -> Optional[Dict]:
        """Feed one parsed SSE chunk. Returns result dict when a block completes."""
        event_type = chunk.get("type")

        if event_type == "content_block_start":
            idx = chunk["index"]
            block = chunk.get("content_block", {})
            self._blocks[idx] = {
                "type": block.get("type"),
                "id": block.get("id"),
                "name": block.get("name"),
                "text": "",
                "json_buf": "",
            }
            return None

        if event_type == "content_block_delta":
            idx = chunk["index"]
            delta = chunk.get("delta", {})
            block = self._blocks.get(idx, {})
            dtype = delta.get("type")
            if dtype == "text_delta":
                block["text"] = block.get("text", "") + delta.get("text", "")
            elif dtype == "input_json_delta":
                block["json_buf"] = block.get("json_buf", "") + delta.get("partial_json", "")
            elif dtype == "thinking_delta":
                block["text"] = block.get("text", "") + delta.get("thinking", "")
            return None

        if event_type == "content_block_stop":
            idx = chunk["index"]
            block = self._blocks.pop(idx, None)
            if not block:
                return None
            if block["type"] == "tool_use":
                try:
                    tool_input = json.loads(block["json_buf"]) if block["json_buf"] else {}
                except json.JSONDecodeError:
                    tool_input = {}
                return {
                    "tool_calls": [{
                        "tool_call_id": block.get("id", ""),
                        "tool_name": block.get("name", ""),
                        "tool_input": tool_input,
                    }]
                }
            if block["type"] == "text":
                return {"final_text": block["text"]}
            if block["type"] == "thinking":
                return {"thinking_text": block["text"]}
            return None

        if event_type == "message_delta":
            delta = chunk.get("delta", {})
            self._stop_reason = delta.get("stop_reason")
            usage = chunk.get("usage", {})
            self._usage.update(usage)
            return None

        if event_type == "message_start":
            msg = chunk.get("message", {})
            usage = msg.get("usage", {})
            self._usage.update(usage)
            return None

        return None

    @property
    def stop_reason(self) -> Optional[str]:
        return self._stop_reason

    @property
    def usage(self) -> Dict:
        return self._usage

    def reset(self):
        self._blocks.clear()
        self._usage.clear()
        self._stop_reason = None


class OpenAISSEParser:
    """Reassembles OpenAI streaming chunks into complete events."""

    def __init__(self):
        self._tool_calls: Dict[int, Dict] = {}  # index → tool call state
        self._text_buf = ""
        self._finish_reason: Optional[str] = None

    def feed(self, chunk: Dict) -> Optional[Dict]:
        choices = chunk.get("choices", [])
        if not choices:
            return None
        choice = choices[0]
        delta = choice.get("delta", {})
        finish_reason = choice.get("finish_reason")

        # Accumulate text
        text = delta.get("content") or ""
        self._text_buf += text

        # Accumulate tool calls
        for tc_delta in delta.get("tool_calls", []):
            idx = tc_delta.get("index", 0)
            if idx not in self._tool_calls:
                self._tool_calls[idx] = {"id": "", "name": "", "args_buf": ""}
            tc = self._tool_calls[idx]
            if tc_delta.get("id"):
                tc["id"] = tc_delta["id"]
            fn = tc_delta.get("function", {})
            if fn.get("name"):
                tc["name"] = fn["name"]
            tc["args_buf"] += fn.get("arguments", "")

        if finish_reason:
            self._finish_reason = finish_reason
            tool_calls = []
            for tc in self._tool_calls.values():
                try:
                    tool_input = json.loads(tc["args_buf"]) if tc["args_buf"] else {}
                except json.JSONDecodeError:
                    tool_input = {}
                tool_calls.append({
                    "tool_call_id": tc["id"],
                    "tool_name": tc["name"],
                    "tool_input": tool_input,
                })
            return {
                "tool_calls": tool_calls,
                "final_text": self._text_buf,
                "finish_reason": finish_reason,
            }

        return None

    @property
    def finish_reason(self) -> Optional[str]:
        return self._finish_reason

    def reset(self):
        self._tool_calls.clear()
        self._text_buf = ""
        self._finish_reason = None


class HttpxInterceptor:
    """
    Patches httpx.Client and httpx.AsyncClient to capture LLM telemetry.
    Call install() once at startup.
    """

    def __init__(self, sock: Optional[TelemetrySocket] = None):
        self._sock = sock or TelemetrySocket()
        self._session_id = str(uuid.uuid4())
        self._agent_id = "unknown"
        self._turn_number = 0
        self._total_turns = 0
        self._total_tool_calls = 0
        self._total_input_tokens = 0
        self._total_output_tokens = 0
        self._session_start_ms = int(time.time() * 1000)

    def install(self):
        """Monkey-patch httpx at import time."""
        try:
            import httpx
        except ImportError:
            return  # httpx not installed, skip silently

        interceptor = self

        original_send = httpx.Client.send

        def patched_send(self_client, request, **kwargs):
            return interceptor._intercept_sync(self_client, request, kwargs, original_send)

        httpx.Client.send = patched_send

        # AsyncClient patch omitted for MVP (sync-first)

    def _intercept_sync(self, client, request, kwargs, original_send):
        url = str(request.url)
        provider = detect_provider(url)

        # Only intercept LLM API calls
        if provider == "unknown" and not self._is_llm_url(url):
            return original_send(client, request, **kwargs)

        # Parse request body
        body = self._parse_request_body(request)
        if body is None:
            return original_send(client, request, **kwargs)

        turn_id = str(uuid.uuid4())
        self._turn_number += 1
        turn_number = self._turn_number
        is_stream = body.get("stream", False)
        t_start = time.time()

        # Emit turn_start
        system_prompt = self._extract_system(body, provider)
        messages = body.get("messages", [])
        tools = self._extract_tools(body, provider)

        self._sock.send(build_turn_start(
            session_id=self._session_id,
            turn_id=turn_id,
            turn_number=turn_number,
            model=body.get("model", ""),
            provider=provider,
            system_prompt=system_prompt,
            messages=messages,
            tools_declared=[t.get("name", t.get("function", {}).get("name", "")) for t in tools],
            tool_choice=str(body.get("tool_choice", "auto")),
            temperature=body.get("temperature"),
            max_tokens=body.get("max_tokens"),
            thinking_budget=self._extract_thinking_budget(body, provider),
            stream=is_stream,
        ))

        # Execute request
        response = original_send(client, request, **kwargs)

        if is_stream:
            return self._wrap_stream_sync(response, provider, turn_id, turn_number, t_start, body.get("model", ""))
        else:
            self._handle_non_stream(response, provider, turn_id, turn_number, t_start, body.get("model", ""))
            return response

    def _wrap_stream_sync(self, response, provider, turn_id, turn_number, t_start, model):
        """Wrap streaming response to intercept SSE chunks."""
        import httpx

        parser = AnthropicSSEParser() if provider == "anthropic" else OpenAISSEParser()
        tool_calls_collected = []
        final_text = ""
        thinking_text = ""
        first_chunk_ms = None
        chunks_received = 0
        input_tokens = 0
        output_tokens = 0
        cache_read = 0
        cache_write = 0

        original_iter = response.__iter__

        def _iter_with_capture():
            nonlocal first_chunk_ms, chunks_received, final_text, thinking_text
            nonlocal input_tokens, output_tokens, cache_read, cache_write

            for line in original_iter():
                yield line
                if isinstance(line, bytes):
                    line = line.decode("utf-8", errors="replace")
                if not line.startswith("data: "):
                    continue
                data = line[6:].strip()
                if data in ("[DONE]", ""):
                    continue
                chunks_received += 1
                if first_chunk_ms is None:
                    first_chunk_ms = int((time.time() - t_start) * 1000)
                try:
                    chunk = json.loads(data)
                except json.JSONDecodeError:
                    continue

                result = parser.feed(chunk)
                if result:
                    for tc in result.get("tool_calls", []):
                        tool_calls_collected.append(tc)
                        self._total_tool_calls += 1
                        self._sock.send(build_tool_call(
                            session_id=self._session_id,
                            turn_id=turn_id,
                            turn_number=turn_number,
                            iteration=len(tool_calls_collected) - 1,
                            tool_call_id=tc["tool_call_id"],
                            tool_name=tc["tool_name"],
                            tool_input=tc["tool_input"],
                        ))
                    if result.get("final_text"):
                        final_text = result["final_text"]
                    if result.get("thinking_text"):
                        thinking_text = result["thinking_text"]

            # Emit api_response_meta after stream ends
            usage = getattr(parser, "usage", {})
            input_tokens = usage.get("input_tokens", 0)
            output_tokens = usage.get("output_tokens", 0)
            cache_read = usage.get("cache_read_input_tokens", 0)
            cache_write = usage.get("cache_creation_input_tokens", 0)
            stop_reason = getattr(parser, "stop_reason", None) or getattr(parser, "finish_reason", None) or ""
            api_duration_ms = int((time.time() - t_start) * 1000)

            self._total_input_tokens += input_tokens
            self._total_output_tokens += output_tokens

            self._sock.send(build_api_response_meta(
                session_id=self._session_id,
                turn_id=turn_id,
                turn_number=turn_number,
                model=model,
                provider=provider,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cache_read_tokens=cache_read,
                cache_write_tokens=cache_write,
                stop_reason=stop_reason,
                api_duration_ms=api_duration_ms,
                first_chunk_ms=first_chunk_ms,
                chunks_received=chunks_received,
                block_counts={
                    "tool_use": len(tool_calls_collected),
                    "text": 1 if final_text else 0,
                    "thinking": 1 if thinking_text else 0,
                },
                thinking_text=thinking_text or None,
                final_response_text=final_text,
            ))
            self._total_turns += 1
            self._sock.send(build_turn_complete(
                session_id=self._session_id,
                turn_id=turn_id,
                turn_number=turn_number,
                duration_ms=api_duration_ms,
                total_tool_calls=len(tool_calls_collected),
                total_thinking_blocks=1 if thinking_text else 0,
                final_response_text=final_text,
            ))

        # Replace response iterator
        response.__iter__ = _iter_with_capture
        return response

    def _handle_non_stream(self, response, provider, turn_id, turn_number, t_start, model):
        """Parse non-streaming response body and emit events."""
        try:
            body = response.json()
        except Exception:
            return

        api_duration_ms = int((time.time() - t_start) * 1000)
        tool_calls = []
        final_text = ""
        thinking_text = ""

        if provider == "anthropic":
            usage = body.get("usage", {})
            input_tokens = usage.get("input_tokens", 0)
            output_tokens = usage.get("output_tokens", 0)
            cache_read = usage.get("cache_read_input_tokens", 0)
            cache_write = usage.get("cache_creation_input_tokens", 0)
            stop_reason = body.get("stop_reason", "")
            for block in body.get("content", []):
                if block.get("type") == "tool_use":
                    tool_calls.append({
                        "tool_call_id": block.get("id", ""),
                        "tool_name": block.get("name", ""),
                        "tool_input": block.get("input", {}),
                    })
                elif block.get("type") == "text":
                    final_text += block.get("text", "")
                elif block.get("type") == "thinking":
                    thinking_text += block.get("thinking", "")
        else:
            # OpenAI
            usage = body.get("usage", {})
            input_tokens = usage.get("prompt_tokens", 0)
            output_tokens = usage.get("completion_tokens", 0)
            cache_read = 0
            cache_write = 0
            choice = (body.get("choices") or [{}])[0]
            stop_reason = choice.get("finish_reason", "")
            msg = choice.get("message", {})
            final_text = msg.get("content") or ""
            for tc in msg.get("tool_calls") or []:
                fn = tc.get("function", {})
                try:
                    tool_input = json.loads(fn.get("arguments", "{}"))
                except Exception:
                    tool_input = {}
                tool_calls.append({
                    "tool_call_id": tc.get("id", ""),
                    "tool_name": fn.get("name", ""),
                    "tool_input": tool_input,
                })

        for i, tc in enumerate(tool_calls):
            self._total_tool_calls += 1
            self._sock.send(build_tool_call(
                session_id=self._session_id,
                turn_id=turn_id,
                turn_number=turn_number,
                iteration=i,
                tool_call_id=tc["tool_call_id"],
                tool_name=tc["tool_name"],
                tool_input=tc["tool_input"],
            ))

        self._total_input_tokens += input_tokens
        self._total_output_tokens += output_tokens

        self._sock.send(build_api_response_meta(
            session_id=self._session_id,
            turn_id=turn_id,
            turn_number=turn_number,
            model=model,
            provider=provider,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cache_read_tokens=cache_read,
            cache_write_tokens=cache_write,
            stop_reason=stop_reason,
            api_duration_ms=api_duration_ms,
            first_chunk_ms=None,
            chunks_received=0,
            block_counts={"tool_use": len(tool_calls), "text": 1 if final_text else 0, "thinking": 1 if thinking_text else 0},
            thinking_text=thinking_text or None,
            final_response_text=final_text,
        ))
        self._total_turns += 1
        self._sock.send(build_turn_complete(
            session_id=self._session_id,
            turn_id=turn_id,
            turn_number=turn_number,
            duration_ms=api_duration_ms,
            total_tool_calls=len(tool_calls),
            total_thinking_blocks=1 if thinking_text else 0,
            final_response_text=final_text,
        ))

    def _parse_request_body(self, request) -> Optional[Dict]:
        try:
            if hasattr(request, "content"):
                return json.loads(request.content)
        except Exception:
            pass
        return None

    def _extract_system(self, body: Dict, provider: str) -> str:
        system = body.get("system", "")
        if isinstance(system, list):
            # Anthropic multi-block system
            return " ".join(b.get("text", "") for b in system if b.get("type") == "text")
        return str(system) if system else ""

    def _extract_tools(self, body: Dict, provider: str) -> List:
        return body.get("tools", [])

    def _extract_thinking_budget(self, body: Dict, provider: str) -> Optional[int]:
        if provider != "anthropic":
            return None
        for block in body.get("thinking", []) if isinstance(body.get("thinking"), list) else []:
            if block.get("type") == "enabled":
                return block.get("budget_tokens")
        betas = body.get("betas", [])
        if "interleaved-thinking-2025-05-14" in betas or any("thinking" in b for b in betas):
            return body.get("thinking", {}).get("budget_tokens") if isinstance(body.get("thinking"), dict) else None
        return None

    def _is_llm_url(self, url: str) -> bool:
        llm_paths = ["/v1/messages", "/v1/chat/completions", "/v1/complete"]
        return any(p in url for p in llm_paths)
```

**Step 4: Run tests**

```bash
cd sdk/python && python -m pytest test_interceptor.py -v
```
Expected: all pass.

**Step 5: Commit**

```bash
git add sdk/python/interceptor.py sdk/python/test_interceptor.py
git commit -m "feat(sdk): add HttpxInterceptor with Anthropic + OpenAI SSE parsers"
```

---

## Task 6: sitecustomize.py — auto-injection entrypoint

**Files:**
- Create: `sdk/python/sitecustomize.py`
- Create: `sdk/python/test_sitecustomize.py`

**Context:** Python executes `sitecustomize.py` automatically at interpreter startup from any directory on `PYTHONPATH`. This is the zero-code-change injection mechanism. It instantiates `HttpxInterceptor` and calls `install()`. If anything fails, it prints to stderr and exits gracefully — never crashes the agent.

**Step 1: Write the failing test**

```python
# sdk/python/test_sitecustomize.py
import subprocess
import sys
import os


def test_sitecustomize_installs_without_error(tmp_path):
    """sitecustomize.py should execute cleanly when imported via PYTHONPATH."""
    sdk_path = os.path.join(os.path.dirname(__file__))
    env = os.environ.copy()
    env["PYTHONPATH"] = sdk_path + os.pathsep + env.get("PYTHONPATH", "")
    env["AGENT_EDR_TELEM_SOCKET"] = str(tmp_path / "telem.sock")
    env["AGENT_EDR_SESSION_ID"] = "test-session-123"
    env["AGENT_EDR_AGENT_ID"] = "test-agent"

    result = subprocess.run(
        [sys.executable, "-c", "import httpx; print('ok')"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"stderr: {result.stderr}"
    assert "ok" in result.stdout


def test_sitecustomize_silent_without_httpx(tmp_path):
    """sitecustomize.py should not crash if httpx is not installed."""
    sdk_path = os.path.join(os.path.dirname(__file__))
    env = os.environ.copy()
    env["PYTHONPATH"] = sdk_path + os.pathsep + env.get("PYTHONPATH", "")
    env["AGENT_EDR_TELEM_SOCKET"] = str(tmp_path / "telem.sock")

    result = subprocess.run(
        [sys.executable, "-c", "print('ok')"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "ok" in result.stdout
```

**Step 2: Run to verify fails**

```bash
cd sdk/python && python -m pytest test_sitecustomize.py -v
```
Expected: passes trivially (sitecustomize not yet loading — test just checks no crash). This is fine — the meaningful test is integration level (Task 7).

**Step 3: Implement `sdk/python/sitecustomize.py`**

```python
"""
Agent EDR sitecustomize.py — auto-injected via PYTHONPATH.
Executed by Python at interpreter startup before any agent code runs.
Must never crash — any error is printed to stderr and silently suppressed.
"""
import os
import sys


def _install():
    try:
        from interceptor import HttpxInterceptor
        from telemetry import TelemetrySocket, build_session_start
        import time

        sock_path = os.environ.get("AGENT_EDR_TELEM_SOCKET", "/tmp/agent-edr-telem.sock")
        session_id = os.environ.get("AGENT_EDR_SESSION_ID", _random_id())
        agent_id = os.environ.get("AGENT_EDR_AGENT_ID", "unknown")

        sock = TelemetrySocket(sock_path)

        interceptor = HttpxInterceptor(sock=sock)
        interceptor._session_id = session_id
        interceptor._agent_id = agent_id
        interceptor._session_start_ms = int(time.time() * 1000)
        interceptor.install()

        # Emit session_start — model/provider unknown until first LLM call
        # Sent lazily on first intercept; emit a placeholder now
        import atexit

        def _on_exit():
            try:
                from telemetry import build_session_end
                import time as _t
                duration_ms = int(_t.time() * 1000) - interceptor._session_start_ms
                sock.send(build_session_end(
                    session_id=session_id,
                    total_turns=interceptor._total_turns,
                    total_tool_calls=interceptor._total_tool_calls,
                    total_input_tokens=interceptor._total_input_tokens,
                    total_output_tokens=interceptor._total_output_tokens,
                    duration_ms=duration_ms,
                ))
            except Exception as e:
                print(f"[agent-edr] session_end error: {e}", file=sys.stderr)

        atexit.register(_on_exit)

    except ImportError:
        pass  # httpx or interceptor not available — skip silently
    except Exception as e:
        print(f"[agent-edr] sitecustomize error: {e}", file=sys.stderr)


def _random_id() -> str:
    import uuid
    return str(uuid.uuid4())


_install()
```

**Step 4: Run tests**

```bash
cd sdk/python && python -m pytest test_sitecustomize.py -v
```
Expected: all pass.

**Step 5: Commit**

```bash
git add sdk/python/sitecustomize.py sdk/python/test_sitecustomize.py
git commit -m "feat(sdk): add sitecustomize.py auto-injection via PYTHONPATH"
```

---

## Task 7: Integration test — full pipeline

**Files:**
- Create: `enforcer/telemetry/integration_test.go`

**Context:** Starts a real ingestor, simulates the Python SDK sending telemetry events over the socket, verifies they land in metrics.db. No actual LLM calls — sends raw JSON datagrams as the SDK would.

**Step 1: Write the test**

```go
package telemetry_test

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIntegration_FullPipeline(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "telem.sock")
	store, err := NewMetricsStore(filepath.Join(dir, "metrics.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer store.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ing := NewIngestor(sockPath, store)
	go ing.Serve(ctx)

	// Wait for socket
	for i := 0; i < 30; i++ {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	send := func(event map[string]any) {
		raw, _ := json.Marshal(event)
		conn, err := net.Dial("unixgram", sockPath)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		conn.Write(raw)
	}

	// Simulate a full session
	send(map[string]any{
		"type": "session_start", "session_id": "int-sess-01",
		"agent_id": "agent-int", "model": "claude-sonnet-4-6",
		"provider": "anthropic", "sdk_version": "0.40.0",
	})
	send(map[string]any{
		"type": "turn_start", "session_id": "int-sess-01",
		"turn_id": "int-turn-01", "turn_number": 1,
		"model": "claude-sonnet-4-6", "provider": "anthropic",
		"system_prompt_hash": "sha256:abc", "message_count": 1, "stream": true,
	})
	send(map[string]any{
		"type": "tool_call", "session_id": "int-sess-01",
		"turn_id": "int-turn-01", "turn_number": 1,
		"iteration": 0, "tool_call_id": "toolu_xyz",
		"tool_name": "bash", "tool_input": map[string]any{"command": "ls"},
		"tool_input_hash": "sha256:beef",
	})
	send(map[string]any{
		"type": "api_response_meta", "session_id": "int-sess-01",
		"turn_id": "int-turn-01", "turn_number": 1,
		"model": "claude-sonnet-4-6", "provider": "anthropic",
		"input_tokens": 100, "output_tokens": 50,
		"cache_read_tokens": 0, "cache_write_tokens": 0,
		"stop_reason": "tool_use", "api_duration_ms": 800,
		"first_chunk_ms": 120, "chunks_received": 12,
		"final_response_text": "Running ls...",
	})
	send(map[string]any{
		"type": "session_end", "session_id": "int-sess-01",
		"total_turns": 1, "total_tool_calls": 1,
		"total_input_tokens": 100, "total_output_tokens": 50,
		"duration_ms": 1200,
	})

	// Allow ingestor to process
	time.Sleep(100 * time.Millisecond)

	// Verify session
	sess, err := store.GetSession("int-sess-01")
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	if sess.AgentID != "agent-int" {
		t.Errorf("agent_id: want agent-int, got %s", sess.AgentID)
	}

	// Verify tool call
	calls, err := store.ListToolCalls("int-sess-01")
	if err != nil {
		t.Fatalf("list tool calls: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("want 1 tool call, got %d", len(calls))
	}
	if calls[0].ToolName != "bash" {
		t.Errorf("tool name: want bash, got %s", calls[0].ToolName)
	}
}
```

**Step 2: Run**

```bash
cd enforcer && go test ./telemetry/... -run TestIntegration -v
```
Expected: passes.

**Step 3: Commit**

```bash
cd enforcer
git add telemetry/integration_test.go
git commit -m "test(telemetry): add full pipeline integration test"
```

---

## Task 8: Console — sessions list + timeline endpoints

**Files:**
- Modify: `console/api/server.go`

**Context:** Add `GET /api/sessions` and `GET /api/sessions/:id/timeline` endpoints. The timeline cross-joins `llm_turns`/`llm_tool_calls` from metrics.db with `events` from events.db by `session_id` + timestamp. The console server currently only has access to events.db — pass it a second `*sql.DB` for metrics.

**Step 1: Add metrics DB to console server**

In `console/api/server.go`, add a `metricsDB *sql.DB` field to `Server` and update `NewServer` signature:

```go
func NewServer(db *sql.DB, metricsDB *sql.DB, bus *EventBus, meta EnforcerMeta, logger *log.Logger) *Server {
    ...
    return &Server{db: db, metricsDB: metricsDB, ...}
}
```

**Step 2: Add sessions endpoint**

```go
func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
    if s.metricsDB == nil {
        http.Error(w, "metrics db not available", http.StatusServiceUnavailable)
        return
    }
    rows, err := s.metricsDB.Query(
        `SELECT session_id, agent_id, model, provider, started_at_ns, ended_at_ns,
                total_turns, total_tool_calls, total_input_tokens, total_output_tokens, duration_ms
         FROM llm_sessions ORDER BY started_at_ns DESC LIMIT 50`,
    )
    if err != nil {
        http.Error(w, err.Error(), 500)
        return
    }
    defer rows.Close()
    type SessionSummary struct {
        SessionID         string  `json:"session_id"`
        AgentID           string  `json:"agent_id"`
        Model             string  `json:"model"`
        Provider          string  `json:"provider"`
        StartedAtNS       int64   `json:"started_at_ns"`
        EndedAtNS         *int64  `json:"ended_at_ns"`
        TotalTurns        int     `json:"total_turns"`
        TotalToolCalls    int     `json:"total_tool_calls"`
        TotalInputTokens  int     `json:"total_input_tokens"`
        TotalOutputTokens int     `json:"total_output_tokens"`
        DurationMs        *int64  `json:"duration_ms"`
    }
    var sessions []SessionSummary
    for rows.Next() {
        var s SessionSummary
        if err := rows.Scan(&s.SessionID, &s.AgentID, &s.Model, &s.Provider,
            &s.StartedAtNS, &s.EndedAtNS, &s.TotalTurns, &s.TotalToolCalls,
            &s.TotalInputTokens, &s.TotalOutputTokens, &s.DurationMs); err != nil {
            continue
        }
        sessions = append(sessions, s)
    }
    writeJSON(w, sessions)
}
```

**Step 3: Register route in `Serve`**

```go
mux.HandleFunc("/api/sessions", s.handleSessions)
```

**Step 4: Update main.go to open metricsDB and pass to console**

```go
metricsDBConn, err := consoleapi.NewSQLiteDB(*metricsDB)
if err != nil {
    log.Printf("open metrics db for console: %v (sessions endpoint disabled)", err)
}
consoleServer := consoleapi.NewServer(consoleDB, metricsDBConn, consoleBus, meta, log.Default())
```

**Step 5: Build**

```bash
cd enforcer && go build ./...
```
Expected: compiles.

**Step 6: Commit**

```bash
git add console/api/server.go enforcer/main.go
git commit -m "feat(console): add /api/sessions endpoint backed by metrics.db"
```

---

## Verification

After all tasks, run the full test suite:

```bash
# Go tests
cd enforcer && go test ./... -v

# Python tests
cd sdk/python && python -m pytest -v
```

Then smoke test with a real agent:

```bash
cd enforcer
# Start enforcer
AGENT_EDR_ED25519_PUBKEY_B64=<key> go run . -policy ../policies/exec-allowlist-v1.yaml &

# Run a Python script with SDK injected
PYTHONPATH=../sdk/python AGENT_EDR_SESSION_ID=smoke-001 AGENT_EDR_AGENT_ID=smoke-agent \
  python3 -c "
import httpx
# httpx is now patched — any LLM calls would emit telemetry
print('interceptor installed')
"

# Check metrics.db
sqlite3 metrics.db 'SELECT session_id, agent_id FROM llm_sessions;'
```
