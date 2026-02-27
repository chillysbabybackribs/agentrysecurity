package telemetry_test

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"agentedr/enforcer/telemetry"
)

// waitForSocket polls os.Stat until the socket file appears or the deadline passes.
func waitForSocket(t *testing.T, sockPath string, deadline time.Duration) {
	t.Helper()
	end := time.Now().Add(deadline)
	for time.Now().Before(end) {
		if _, err := os.Stat(sockPath); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("socket %s did not appear within %s", sockPath, deadline)
}

// sendDgram dials a unixgram socket and sends a single datagram to sockPath.
func sendDgram(t *testing.T, sockPath string, data []byte) {
	t.Helper()
	conn, err := net.Dial("unixgram", sockPath)
	if err != nil {
		t.Fatalf("dial unixgram %s: %v", sockPath, err)
	}
	defer conn.Close()
	if _, err := conn.Write(data); err != nil {
		t.Fatalf("write dgram: %v", err)
	}
}

func TestIngestor_ReceivesSessionStart(t *testing.T) {
	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "telem.sock")
	dbPath := filepath.Join(tmpDir, "metrics.db")

	store, err := telemetry.NewMetricsStore(dbPath)
	if err != nil {
		t.Fatalf("new metrics store: %v", err)
	}
	defer store.Close()

	ing := telemetry.NewIngestor(sockPath, store)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- ing.Serve(ctx)
	}()

	waitForSocket(t, sockPath, 200*time.Millisecond)

	evt := map[string]any{
		"type":        "session_start",
		"session_id":  "test-sess-001",
		"agent_id":    "agent-test",
		"model":       "claude-opus-4-6",
		"provider":    "anthropic",
		"sdk_version": "1.0.0",
		"started_at_ns": 1_000_000_000,
	}
	raw, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("marshal session_start: %v", err)
	}
	sendDgram(t, sockPath, raw)

	// Give ingestor time to process.
	time.Sleep(50 * time.Millisecond)

	got, err := store.GetSession("test-sess-001")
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

	// Cancel context and wait for Serve to return cleanly.
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Serve returned error after cancel: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Serve did not return within 500ms after cancel")
	}
}

func TestIngestor_ReceivesToolCall(t *testing.T) {
	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "telem.sock")
	dbPath := filepath.Join(tmpDir, "metrics.db")

	store, err := telemetry.NewMetricsStore(dbPath)
	if err != nil {
		t.Fatalf("new metrics store: %v", err)
	}
	defer store.Close()

	ing := telemetry.NewIngestor(sockPath, store)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- ing.Serve(ctx)
	}()

	waitForSocket(t, sockPath, 200*time.Millisecond)

	// 1. session_start
	sessEvt := map[string]any{
		"type":          "session_start",
		"session_id":    "test-sess-001",
		"agent_id":      "agent-test",
		"model":         "claude-opus-4-6",
		"provider":      "anthropic",
		"sdk_version":   "1.0.0",
		"started_at_ns": 1_000_000_000,
	}
	raw, _ := json.Marshal(sessEvt)
	sendDgram(t, sockPath, raw)
	time.Sleep(10 * time.Millisecond)

	// 2. turn_start
	turnEvt := map[string]any{
		"type":          "turn_start",
		"session_id":    "test-sess-001",
		"turn_id":       "turn-001",
		"turn_number":   1,
		"model":         "claude-opus-4-6",
		"provider":      "anthropic",
		"stream":        false,
		"started_at_ns": 1_000_000_001,
	}
	raw, _ = json.Marshal(turnEvt)
	sendDgram(t, sockPath, raw)
	time.Sleep(10 * time.Millisecond)

	// 3. tool_call
	toolEvt := map[string]any{
		"type":          "tool_call",
		"session_id":    "test-sess-001",
		"turn_id":       "turn-001",
		"turn_number":   1,
		"iteration":     1,
		"tool_call_id":  "tc-001",
		"tool_name":     "bash",
		"tool_input":    map[string]any{"command": "ls -la"},
		"tool_input_hash": "deadbeef",
		"ts_ns":         1_000_000_002,
	}
	raw, _ = json.Marshal(toolEvt)
	sendDgram(t, sockPath, raw)

	time.Sleep(50 * time.Millisecond)

	calls, err := store.ListToolCalls("test-sess-001")
	if err != nil {
		t.Fatalf("list tool calls: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("expected 1 tool call, got %d", len(calls))
	}
	if calls[0].ToolName != "bash" {
		t.Fatalf("expected ToolName=bash, got %s", calls[0].ToolName)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Serve returned error after cancel: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Serve did not return within 500ms after cancel")
	}
}
