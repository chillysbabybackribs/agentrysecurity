package telemetry_test

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/mattn/go-sqlite3"

	"agentedr/enforcer/telemetry"
)

func TestMetricsStore_OpenAndSchema(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "metrics.db")
	store, err := telemetry.NewMetricsStore(dbPath)
	if err != nil {
		t.Fatalf("open metrics store: %v", err)
	}
	defer store.Close()

	mode, err := store.JournalMode()
	if err != nil {
		t.Fatalf("journal mode: %v", err)
	}
	if strings.ToLower(mode) != "wal" {
		t.Fatalf("expected WAL mode, got %s", mode)
	}
}

func TestMetricsStore_InsertSession(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "metrics.db")
	store, err := telemetry.NewMetricsStore(dbPath)
	if err != nil {
		t.Fatalf("open metrics store: %v", err)
	}
	defer store.Close()

	row := telemetry.SessionRow{
		SessionID:   "sess-001",
		AgentID:     "agent-test",
		Model:       "claude-opus-4-6",
		Provider:    "anthropic",
		SDKVersion:  "1.0.0",
		StartedAtNS: 1000000000,
	}
	if err := store.InsertSession(row); err != nil {
		t.Fatalf("insert session: %v", err)
	}

	got, err := store.GetSession("sess-001")
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	if got.AgentID != "agent-test" {
		t.Fatalf("expected AgentID=agent-test, got %s", got.AgentID)
	}
	if got.Model != "claude-opus-4-6" {
		t.Fatalf("expected Model=claude-opus-4-6, got %s", got.Model)
	}
	if got.Provider != "anthropic" {
		t.Fatalf("expected Provider=anthropic, got %s", got.Provider)
	}
	if got.SDKVersion != "1.0.0" {
		t.Fatalf("expected SDKVersion=1.0.0, got %s", got.SDKVersion)
	}
	if got.StartedAtNS != 1000000000 {
		t.Fatalf("expected StartedAtNS=1000000000, got %d", got.StartedAtNS)
	}
}

func TestMetricsStore_InsertAndUpdateTurn(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "metrics.db")
	store, err := telemetry.NewMetricsStore(dbPath)
	if err != nil {
		t.Fatalf("open metrics store: %v", err)
	}
	defer store.Close()

	// Insert a session first (for foreign key integrity, though SQLite doesn't enforce by default)
	sessRow := telemetry.SessionRow{
		SessionID:   "sess-002",
		AgentID:     "agent-test",
		Model:       "claude-opus-4-6",
		Provider:    "anthropic",
		SDKVersion:  "1.0.0",
		StartedAtNS: 1000000000,
	}
	if err := store.InsertSession(sessRow); err != nil {
		t.Fatalf("insert session: %v", err)
	}

	turnRow := telemetry.TurnRow{
		SessionID:   "sess-002",
		TurnID:      "turn-001",
		TurnNumber:  1,
		Model:       "claude-opus-4-6",
		Provider:    "anthropic",
		Stream:      false,
		StartedAtNS: 1000000001,
	}
	if err := store.InsertTurn(turnRow); err != nil {
		t.Fatalf("insert turn: %v", err)
	}

	inputTokens := 100
	outputTokens := 50
	stopReason := "end_turn"
	update := telemetry.TurnUpdate{
		InputTokens:  &inputTokens,
		OutputTokens: &outputTokens,
		StopReason:   &stopReason,
	}
	if err := store.UpdateTurn("turn-001", update); err != nil {
		t.Fatalf("update turn: %v", err)
	}

	got, err := store.GetTurn("turn-001")
	if err != nil {
		t.Fatalf("get turn: %v", err)
	}
	if got.InputTokens == nil {
		t.Fatal("expected InputTokens to be non-nil after update")
	}
	if *got.InputTokens != 100 {
		t.Fatalf("expected InputTokens=100, got %d", *got.InputTokens)
	}
	if got.OutputTokens == nil {
		t.Fatal("expected OutputTokens to be non-nil after update")
	}
	if *got.OutputTokens != 50 {
		t.Fatalf("expected OutputTokens=50, got %d", *got.OutputTokens)
	}
	if got.StopReason == nil {
		t.Fatal("expected StopReason to be non-nil after update")
	}
	if *got.StopReason != "end_turn" {
		t.Fatalf("expected StopReason=end_turn, got %s", *got.StopReason)
	}
}

func TestMetricsStore_InsertToolCall(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "metrics.db")
	store, err := telemetry.NewMetricsStore(dbPath)
	if err != nil {
		t.Fatalf("open metrics store: %v", err)
	}
	defer store.Close()

	sessRow := telemetry.SessionRow{
		SessionID:   "sess-003",
		AgentID:     "agent-test",
		Model:       "claude-opus-4-6",
		Provider:    "anthropic",
		SDKVersion:  "1.0.0",
		StartedAtNS: 1000000000,
	}
	if err := store.InsertSession(sessRow); err != nil {
		t.Fatalf("insert session: %v", err)
	}

	tc := telemetry.ToolCallRow{
		SessionID:     "sess-003",
		TurnID:        "turn-002",
		TurnNumber:    1,
		Iteration:     1,
		ToolCallID:    "tc-001",
		ToolName:      "bash",
		ToolInputJSON: `{"command":"ls -la"}`,
		ToolInputHash: "abc123",
		TsNS:          1000000002,
	}
	if err := store.InsertToolCall(tc); err != nil {
		t.Fatalf("insert tool call: %v", err)
	}

	calls, err := store.ListToolCalls("sess-003")
	if err != nil {
		t.Fatalf("list tool calls: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("expected 1 tool call, got %d", len(calls))
	}
	if calls[0].ToolName != "bash" {
		t.Fatalf("expected ToolName=bash, got %s", calls[0].ToolName)
	}
	if calls[0].ToolCallID != "tc-001" {
		t.Fatalf("expected ToolCallID=tc-001, got %s", calls[0].ToolCallID)
	}
	if calls[0].ToolInputJSON != `{"command":"ls -la"}` {
		t.Fatalf("expected ToolInputJSON={\"command\":\"ls -la\"}, got %s", calls[0].ToolInputJSON)
	}
}

func TestMetricsStore_ListSessions(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "metrics.db")
	store, err := telemetry.NewMetricsStore(dbPath)
	if err != nil {
		t.Fatalf("open metrics store: %v", err)
	}
	defer store.Close()

	// Insert two sessions with different started_at_ns (older first).
	older := telemetry.SessionRow{
		SessionID:   "sess-list-001",
		AgentID:     "agent-a",
		Model:       "claude-opus-4-6",
		Provider:    "anthropic",
		SDKVersion:  "1.0.0",
		StartedAtNS: 1000000000,
	}
	newer := telemetry.SessionRow{
		SessionID:   "sess-list-002",
		AgentID:     "agent-b",
		Model:       "claude-opus-4-6",
		Provider:    "anthropic",
		SDKVersion:  "1.0.0",
		StartedAtNS: 2000000000,
	}
	if err := store.InsertSession(older); err != nil {
		t.Fatalf("insert older session: %v", err)
	}
	if err := store.InsertSession(newer); err != nil {
		t.Fatalf("insert newer session: %v", err)
	}

	sessions, err := store.ListSessions(10)
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions, got %d", len(sessions))
	}
	// Verify DESC order: newest first.
	if sessions[0].SessionID != "sess-list-002" {
		t.Fatalf("expected newest session first, got %s", sessions[0].SessionID)
	}
	if sessions[1].SessionID != "sess-list-001" {
		t.Fatalf("expected older session second, got %s", sessions[1].SessionID)
	}
	if sessions[0].StartedAtNS <= sessions[1].StartedAtNS {
		t.Fatalf("expected descending started_at_ns, got %d <= %d",
			sessions[0].StartedAtNS, sessions[1].StartedAtNS)
	}
}

func TestMetricsStore_InsertHealth(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "metrics.db")
	store, err := telemetry.NewMetricsStore(dbPath)
	if err != nil {
		t.Fatalf("open metrics store: %v", err)
	}
	defer store.Close()

	sessRow := telemetry.SessionRow{
		SessionID:   "sess-health-001",
		AgentID:     "agent-test",
		Model:       "claude-opus-4-6",
		Provider:    "anthropic",
		SDKVersion:  "1.0.0",
		StartedAtNS: 1000000000,
	}
	if err := store.InsertSession(sessRow); err != nil {
		t.Fatalf("insert session: %v", err)
	}

	detail := "latency spike"
	valueMs := 250
	hr := telemetry.HealthRow{
		SessionID: "sess-health-001",
		TsNS:      1000000001,
		Event:     "api_slow",
		Detail:    &detail,
		ValueMs:   &valueMs,
	}
	if err := store.InsertHealth(hr); err != nil {
		t.Fatalf("insert health: %v", err)
	}

	// Close the store before opening a second connection to the same file.
	store.Close()

	// Open a raw connection to verify the row landed.
	rawDB, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatalf("open raw db: %v", err)
	}
	defer rawDB.Close()

	var count int
	if err := rawDB.QueryRow(
		`SELECT COUNT(*) FROM llm_health WHERE session_id = ?`,
		"sess-health-001",
	).Scan(&count); err != nil {
		t.Fatalf("count health rows: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 health row, got %d", count)
	}
}

func TestMetricsStore_UpdateTurn_NotFound(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "metrics.db")
	store, err := telemetry.NewMetricsStore(dbPath)
	if err != nil {
		t.Fatalf("open metrics store: %v", err)
	}
	defer store.Close()

	inputTokens := 42
	update := telemetry.TurnUpdate{
		InputTokens: &inputTokens,
	}
	err = store.UpdateTurn("nonexistent-turn-id", update)
	if err == nil {
		t.Fatal("expected error for UpdateTurn on nonexistent turn_id, got nil")
	}
	if !strings.Contains(err.Error(), "nonexistent-turn-id") {
		t.Fatalf("expected error to mention turn ID, got: %v", err)
	}
}
