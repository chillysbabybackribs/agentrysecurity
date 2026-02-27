package telemetry

import (
	"database/sql"
	"fmt"
	"strings"

	_ "github.com/mattn/go-sqlite3"
)

// SessionRow represents one row in llm_sessions.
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

// TurnRow represents one row in llm_turns.
// Inserted at turn_start, updated by api_response_meta + turn_complete.
type TurnRow struct {
	SessionID         string
	TurnID            string
	TurnNumber        int
	Model             string
	Provider          string
	SystemPromptHash  *string
	MessageCount      *int
	ToolsDeclaredJSON *string // JSON array string
	ToolChoice        *string
	Temperature       *float64
	MaxTokens         *int
	ThinkingBudget    *int
	Stream            bool
	StartedAtNS       int64
	// Response fields (nil before api_response_meta)
	InputTokens       *int
	OutputTokens      *int
	CacheReadTokens   *int
	CacheWriteTokens  *int
	StopReason        *string
	APIDurationMs     *int
	FirstChunkMs      *int
	ChunksReceived    *int
	ToolCallCount     int
	ThinkingBlocks    int
	FinalResponseText *string
	EndedAtNS         *int64
}

// TurnUpdate contains fields set by api_response_meta and turn_complete.
// Only non-nil fields are applied.
type TurnUpdate struct {
	InputTokens       *int
	OutputTokens      *int
	CacheReadTokens   *int
	CacheWriteTokens  *int
	StopReason        *string
	APIDurationMs     *int
	FirstChunkMs      *int
	ChunksReceived    *int
	ToolCallCount     *int
	ThinkingBlocks    *int
	FinalResponseText *string
	EndedAtNS         *int64
}

// ToolCallRow represents one row in llm_tool_calls.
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

// HealthRow represents one row in llm_health.
type HealthRow struct {
	SessionID string
	TsNS      int64
	Event     string
	Detail    *string
	ValueMs   *int
}

const schema = `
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
`

// MetricsStore owns metrics.db — LLM cognitive telemetry.
// It is purely observational and NEVER used by the policy engine.
type MetricsStore struct {
	db *sql.DB
}

// NewMetricsStore opens (or creates) the SQLite database at path,
// enables WAL + NORMAL sync, and applies the schema.
func NewMetricsStore(path string) (*MetricsStore, error) {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, fmt.Errorf("open metrics db: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA journal_mode=WAL;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("set WAL mode: %w", err)
	}
	if _, err := db.Exec(`PRAGMA synchronous=NORMAL;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("set synchronous=NORMAL: %w", err)
	}
	if _, err := db.Exec(`PRAGMA wal_autocheckpoint=1000;`); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	return &MetricsStore{db: db}, nil
}

// Close closes the underlying database connection.
func (s *MetricsStore) Close() error {
	return s.db.Close()
}

// JournalMode returns the current SQLite journal mode (should be "wal").
func (s *MetricsStore) JournalMode() (string, error) {
	row := s.db.QueryRow(`PRAGMA journal_mode;`)
	var mode string
	if err := row.Scan(&mode); err != nil {
		return "", err
	}
	return mode, nil
}

// InsertSession inserts a new session row.
func (s *MetricsStore) InsertSession(r SessionRow) error {
	_, err := s.db.Exec(
		`INSERT INTO llm_sessions(
			session_id, agent_id, model, provider, sdk_version,
			started_at_ns, ended_at_ns,
			total_turns, total_tool_calls,
			total_input_tokens, total_output_tokens, total_cache_read_tokens,
			duration_ms
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.SessionID, r.AgentID, r.Model, r.Provider, r.SDKVersion,
		r.StartedAtNS, r.EndedAtNS,
		r.TotalTurns, r.TotalToolCalls,
		r.TotalInputTokens, r.TotalOutputTokens, r.TotalCacheReadTokens,
		r.DurationMs,
	)
	if err != nil {
		return fmt.Errorf("insert session %s: %w", r.SessionID, err)
	}
	return nil
}

// GetSession retrieves a session row by session_id.
func (s *MetricsStore) GetSession(sessionID string) (SessionRow, error) {
	row := s.db.QueryRow(
		`SELECT session_id, agent_id, model, provider, sdk_version,
		        started_at_ns, ended_at_ns,
		        total_turns, total_tool_calls,
		        total_input_tokens, total_output_tokens, total_cache_read_tokens,
		        duration_ms
		 FROM llm_sessions WHERE session_id = ?`,
		sessionID,
	)
	var r SessionRow
	if err := row.Scan(
		&r.SessionID, &r.AgentID, &r.Model, &r.Provider, &r.SDKVersion,
		&r.StartedAtNS, &r.EndedAtNS,
		&r.TotalTurns, &r.TotalToolCalls,
		&r.TotalInputTokens, &r.TotalOutputTokens, &r.TotalCacheReadTokens,
		&r.DurationMs,
	); err != nil {
		return SessionRow{}, fmt.Errorf("get session %s: %w", sessionID, err)
	}
	return r, nil
}

// InsertTurn inserts a new turn row (called at turn_start).
func (s *MetricsStore) InsertTurn(r TurnRow) error {
	stream := 0
	if r.Stream {
		stream = 1
	}
	_, err := s.db.Exec(
		`INSERT INTO llm_turns(
			session_id, turn_id, turn_number, model, provider,
			system_prompt_hash, message_count, tools_declared, tool_choice,
			temperature, max_tokens, thinking_budget, stream,
			input_tokens, output_tokens, stop_reason,
			started_at_ns
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.SessionID, r.TurnID, r.TurnNumber, r.Model, r.Provider,
		r.SystemPromptHash, r.MessageCount, r.ToolsDeclaredJSON, r.ToolChoice,
		r.Temperature, r.MaxTokens, r.ThinkingBudget, stream,
		r.InputTokens, r.OutputTokens, r.StopReason,
		r.StartedAtNS,
	)
	if err != nil {
		return fmt.Errorf("insert turn %s: %w", r.TurnID, err)
	}
	return nil
}

// UpdateTurn applies a COALESCE update — only non-nil fields in u are written.
func (s *MetricsStore) UpdateTurn(turnID string, u TurnUpdate) error {
	type setClause struct {
		col string
		val any
	}
	var sets []setClause

	if u.InputTokens != nil {
		sets = append(sets, setClause{"input_tokens", *u.InputTokens})
	}
	if u.OutputTokens != nil {
		sets = append(sets, setClause{"output_tokens", *u.OutputTokens})
	}
	if u.CacheReadTokens != nil {
		sets = append(sets, setClause{"cache_read_tokens", *u.CacheReadTokens})
	}
	if u.CacheWriteTokens != nil {
		sets = append(sets, setClause{"cache_write_tokens", *u.CacheWriteTokens})
	}
	if u.StopReason != nil {
		sets = append(sets, setClause{"stop_reason", *u.StopReason})
	}
	if u.APIDurationMs != nil {
		sets = append(sets, setClause{"api_duration_ms", *u.APIDurationMs})
	}
	if u.FirstChunkMs != nil {
		sets = append(sets, setClause{"first_chunk_ms", *u.FirstChunkMs})
	}
	if u.ChunksReceived != nil {
		sets = append(sets, setClause{"chunks_received", *u.ChunksReceived})
	}
	if u.ToolCallCount != nil {
		sets = append(sets, setClause{"tool_call_count", *u.ToolCallCount})
	}
	if u.ThinkingBlocks != nil {
		sets = append(sets, setClause{"thinking_blocks", *u.ThinkingBlocks})
	}
	if u.FinalResponseText != nil {
		sets = append(sets, setClause{"final_response_text", *u.FinalResponseText})
	}
	if u.EndedAtNS != nil {
		sets = append(sets, setClause{"ended_at_ns", *u.EndedAtNS})
	}

	if len(sets) == 0 {
		return nil
	}

	parts := make([]string, len(sets))
	args := make([]any, len(sets)+1)
	for i, sc := range sets {
		parts[i] = sc.col + " = ?"
		args[i] = sc.val
	}
	args[len(sets)] = turnID

	query := "UPDATE llm_turns SET " + strings.Join(parts, ", ") + " WHERE turn_id = ?"
	res, err := s.db.Exec(query, args...)
	if err != nil {
		return fmt.Errorf("update turn %s: %w", turnID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("turn %s not found", turnID)
	}
	return nil
}

// GetTurn retrieves a turn row by turn_id, including all response fields.
func (s *MetricsStore) GetTurn(turnID string) (TurnRow, error) {
	row := s.db.QueryRow(
		`SELECT session_id, turn_id, turn_number, model, provider,
		        system_prompt_hash, message_count, tools_declared, tool_choice,
		        temperature, max_tokens, thinking_budget, stream,
		        input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
		        stop_reason, api_duration_ms, first_chunk_ms, chunks_received,
		        tool_call_count, thinking_blocks, final_response_text,
		        started_at_ns, ended_at_ns
		 FROM llm_turns WHERE turn_id = ?`,
		turnID,
	)
	var r TurnRow
	var stream int
	if err := row.Scan(
		&r.SessionID, &r.TurnID, &r.TurnNumber, &r.Model, &r.Provider,
		&r.SystemPromptHash, &r.MessageCount, &r.ToolsDeclaredJSON, &r.ToolChoice,
		&r.Temperature, &r.MaxTokens, &r.ThinkingBudget, &stream,
		&r.InputTokens, &r.OutputTokens, &r.CacheReadTokens, &r.CacheWriteTokens,
		&r.StopReason, &r.APIDurationMs, &r.FirstChunkMs, &r.ChunksReceived,
		&r.ToolCallCount, &r.ThinkingBlocks, &r.FinalResponseText,
		&r.StartedAtNS, &r.EndedAtNS,
	); err != nil {
		return TurnRow{}, fmt.Errorf("get turn %s: %w", turnID, err)
	}
	r.Stream = stream != 0
	return r, nil
}

// InsertToolCall inserts a new tool call row.
func (s *MetricsStore) InsertToolCall(r ToolCallRow) error {
	_, err := s.db.Exec(
		`INSERT INTO llm_tool_calls(
			session_id, turn_id, turn_number, iteration,
			tool_call_id, tool_name, tool_input_json, tool_input_hash, ts_ns
		) VALUES(?,?,?,?,?,?,?,?,?)`,
		r.SessionID, r.TurnID, r.TurnNumber, r.Iteration,
		r.ToolCallID, r.ToolName, r.ToolInputJSON, r.ToolInputHash, r.TsNS,
	)
	if err != nil {
		return fmt.Errorf("insert tool call %s: %w", r.ToolCallID, err)
	}
	return nil
}

// ListToolCalls returns all tool calls for a session, ordered by ts_ns ASC.
func (s *MetricsStore) ListToolCalls(sessionID string) ([]ToolCallRow, error) {
	rows, err := s.db.Query(
		`SELECT session_id, turn_id, turn_number, iteration,
		        tool_call_id, tool_name, tool_input_json, tool_input_hash, ts_ns
		 FROM llm_tool_calls WHERE session_id = ? ORDER BY ts_ns ASC`,
		sessionID,
	)
	if err != nil {
		return nil, fmt.Errorf("list tool calls for session %s: %w", sessionID, err)
	}
	defer rows.Close()

	var out []ToolCallRow
	for rows.Next() {
		var r ToolCallRow
		if err := rows.Scan(
			&r.SessionID, &r.TurnID, &r.TurnNumber, &r.Iteration,
			&r.ToolCallID, &r.ToolName, &r.ToolInputJSON, &r.ToolInputHash, &r.TsNS,
		); err != nil {
			return nil, fmt.Errorf("scan tool call row: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// InsertHealth inserts a health/operational telemetry event.
func (s *MetricsStore) InsertHealth(r HealthRow) error {
	_, err := s.db.Exec(
		`INSERT INTO llm_health(session_id, ts_ns, event, detail, value_ms)
		 VALUES(?,?,?,?,?)`,
		r.SessionID, r.TsNS, r.Event, r.Detail, r.ValueMs,
	)
	if err != nil {
		return fmt.Errorf("insert health event for session %s: %w", r.SessionID, err)
	}
	return nil
}

// UpdateSessionEnd writes aggregate end-of-session counters into llm_sessions.
func (s *MetricsStore) UpdateSessionEnd(sessionID string, endedAtNS int64, totalTurns, totalToolCalls, totalInputTokens, totalOutputTokens, durationMs int) error {
	res, err := s.db.Exec(
		`UPDATE llm_sessions
		 SET ended_at_ns=?, total_turns=?, total_tool_calls=?,
		     total_input_tokens=?, total_output_tokens=?, duration_ms=?
		 WHERE session_id=?`,
		endedAtNS, totalTurns, totalToolCalls,
		totalInputTokens, totalOutputTokens, durationMs,
		sessionID,
	)
	if err != nil {
		return fmt.Errorf("update session end %s: %w", sessionID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("session %s not found", sessionID)
	}
	return nil
}

// ListSessions returns sessions ordered by started_at_ns DESC, up to limit rows.
func (s *MetricsStore) ListSessions(limit int) ([]SessionRow, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(
		`SELECT session_id, agent_id, model, provider, sdk_version,
		        started_at_ns, ended_at_ns,
		        total_turns, total_tool_calls,
		        total_input_tokens, total_output_tokens, total_cache_read_tokens,
		        duration_ms
		 FROM llm_sessions ORDER BY started_at_ns DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer rows.Close()

	var out []SessionRow
	for rows.Next() {
		var r SessionRow
		if err := rows.Scan(
			&r.SessionID, &r.AgentID, &r.Model, &r.Provider, &r.SDKVersion,
			&r.StartedAtNS, &r.EndedAtNS,
			&r.TotalTurns, &r.TotalToolCalls,
			&r.TotalInputTokens, &r.TotalOutputTokens, &r.TotalCacheReadTokens,
			&r.DurationMs,
		); err != nil {
			return nil, fmt.Errorf("scan session row: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
