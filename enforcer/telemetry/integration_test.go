package telemetry_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"agentedr/enforcer/telemetry"
)

// TestIntegration_FullPipeline starts a real Ingestor, sends raw JSON datagrams
// over a Unix socket (simulating the Python SDK), and verifies the events land
// correctly in metrics.db.
func TestIntegration_FullPipeline(t *testing.T) {
	// 1. Setup
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "telem.sock")

	store, err := telemetry.NewMetricsStore(filepath.Join(dir, "metrics.db"))
	if err != nil {
		t.Fatalf("new metrics store: %v", err)
	}
	defer store.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ing := telemetry.NewIngestor(sockPath, store)
	go ing.Serve(ctx)

	// 2. Wait for socket to appear (poll os.Stat, max 200ms).
	waitForSocket(t, sockPath, 200*time.Millisecond)

	// 3. Helper: marshal and send one datagram.
	send := func(event map[string]any) {
		t.Helper()
		raw, err := json.Marshal(event)
		if err != nil {
			t.Fatalf("marshal event: %v", err)
		}
		sendDgram(t, sockPath, raw)
	}

	// 4. Simulate a full session.
	send(map[string]any{
		"type":        "session_start",
		"session_id":  "int-sess-01",
		"agent_id":    "agent-int",
		"model":       "claude-sonnet-4-6",
		"provider":    "anthropic",
		"sdk_version": "0.40.0",
	})
	send(map[string]any{
		"type":               "turn_start",
		"session_id":         "int-sess-01",
		"turn_id":            "int-turn-01",
		"turn_number":        1,
		"model":              "claude-sonnet-4-6",
		"provider":           "anthropic",
		"system_prompt_hash": "sha256:abc",
		"message_count":      1,
		"stream":             true,
	})
	send(map[string]any{
		"type":            "tool_call",
		"session_id":      "int-sess-01",
		"turn_id":         "int-turn-01",
		"turn_number":     1,
		"iteration":       0,
		"tool_call_id":    "toolu_xyz",
		"tool_name":       "bash",
		"tool_input":      map[string]any{"command": "ls"},
		"tool_input_hash": "sha256:beef",
	})
	send(map[string]any{
		"type":                "api_response_meta",
		"session_id":          "int-sess-01",
		"turn_id":             "int-turn-01",
		"turn_number":         1,
		"model":               "claude-sonnet-4-6",
		"provider":            "anthropic",
		"input_tokens":        100,
		"output_tokens":       50,
		"cache_read_tokens":   0,
		"cache_write_tokens":  0,
		"stop_reason":         "tool_use",
		"api_duration_ms":     800,
		"first_chunk_ms":      120,
		"chunks_received":     12,
		"final_response_text": "Running ls...",
	})
	send(map[string]any{
		"type":                "session_end",
		"session_id":          "int-sess-01",
		"total_turns":         1,
		"total_tool_calls":    1,
		"total_input_tokens":  100,
		"total_output_tokens": 50,
		"duration_ms":         1200,
	})

	// 5. Allow ingestor to process all datagrams.
	time.Sleep(100 * time.Millisecond)

	// 6. Verify session landed.
	sess, err := store.GetSession("int-sess-01")
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	if sess.AgentID != "agent-int" {
		t.Fatalf("expected AgentID=agent-int, got %q", sess.AgentID)
	}
	if sess.Model != "claude-sonnet-4-6" {
		t.Fatalf("expected Model=claude-sonnet-4-6, got %q", sess.Model)
	}
	if sess.Provider != "anthropic" {
		t.Fatalf("expected Provider=anthropic, got %q", sess.Provider)
	}

	// 7. Verify tool call landed.
	calls, err := store.ListToolCalls("int-sess-01")
	if err != nil {
		t.Fatalf("list tool calls: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("expected 1 tool call, got %d", len(calls))
	}
	if calls[0].ToolName != "bash" {
		t.Fatalf("expected ToolName=bash, got %q", calls[0].ToolName)
	}

	// 8. Verify turn was updated with tokens from api_response_meta.
	turn, err := store.GetTurn("int-turn-01")
	if err != nil {
		t.Fatalf("get turn: %v", err)
	}
	if turn.InputTokens == nil {
		t.Fatal("expected InputTokens to be non-nil after api_response_meta")
	}
	if *turn.InputTokens != 100 {
		t.Fatalf("expected InputTokens=100, got %d", *turn.InputTokens)
	}
}
