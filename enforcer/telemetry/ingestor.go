package telemetry

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
)

// Ingestor listens on a SOCK_DGRAM Unix socket and dispatches incoming
// telemetry events (fire-and-forget) to MetricsStore.
// It never touches the policy engine or the enforcement event store.
type Ingestor struct {
	sockPath string
	store    *MetricsStore
	logger   *log.Logger
}

// NewIngestor creates an Ingestor that will bind to sockPath and write
// telemetry into store.
func NewIngestor(sockPath string, store *MetricsStore) *Ingestor {
	return &Ingestor{
		sockPath: sockPath,
		store:    store,
		logger:   log.New(os.Stderr, "[telemetry] ", log.LstdFlags),
	}
}

// Serve opens the socket, then loops reading datagrams until ctx is cancelled.
// Returns nil when ctx is done; returns an error on unexpected socket failure.
func (ing *Ingestor) Serve(ctx context.Context) error {
	// Remove any stale socket file from a previous run.
	_ = os.Remove(ing.sockPath)

	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{
		Name: ing.sockPath,
		Net:  "unixgram",
	})
	if err != nil {
		return fmt.Errorf("listen unixgram %s: %w", ing.sockPath, err)
	}
	defer func() {
		conn.Close()
		os.Remove(ing.sockPath)
	}()

	// Close the connection when context is cancelled so the blocking Read
	// below returns immediately.
	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	// 256 KB — well above any realistic telemetry datagram.
	buf := make([]byte, 256*1024)

	for {
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				// Normal shutdown path.
				return nil
			}
			ing.logger.Printf("read error: %v", err)
			return err
		}
		ing.dispatch(buf[:n])
	}
}

// dispatch parses a single JSON datagram and routes it to the correct
// MetricsStore method based on the "type" field.
func (ing *Ingestor) dispatch(raw []byte) {
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		ing.logger.Printf("unmarshal telemetry event: %v", err)
		return
	}

	evtType := strField(env, "type")
	switch evtType {

	case "session_start":
		r := SessionRow{
			SessionID:   strField(env, "session_id"),
			AgentID:     strField(env, "agent_id"),
			Model:       strField(env, "model"),
			Provider:    strField(env, "provider"),
			SDKVersion:  strField(env, "sdk_version"),
			StartedAtNS: int64(intField(env, "started_at_ns")),
		}
		if err := ing.store.InsertSession(r); err != nil {
			ing.logger.Printf("insert session %s: %v", r.SessionID, err)
		}

	case "turn_start":
		r := TurnRow{
			SessionID:   strField(env, "session_id"),
			TurnID:      strField(env, "turn_id"),
			TurnNumber:  intField(env, "turn_number"),
			Model:       strField(env, "model"),
			Provider:    strField(env, "provider"),
			Stream:      boolField(env, "stream"),
			StartedAtNS: int64(intField(env, "started_at_ns")),
		}
		if v, ok := env["system_prompt_hash"]; ok && v != nil {
			s := fmt.Sprintf("%v", v)
			r.SystemPromptHash = &s
		}
		if v, ok := env["message_count"]; ok && v != nil {
			n := intField(env, "message_count")
			r.MessageCount = &n
		}
		if v, ok := env["tools_declared"]; ok && v != nil {
			// tools_declared may arrive as a JSON array; re-marshal to string.
			b, err := json.Marshal(v)
			if err == nil {
				s := string(b)
				r.ToolsDeclaredJSON = &s
			}
		}
		if v, ok := env["tool_choice"]; ok && v != nil {
			s := fmt.Sprintf("%v", v)
			r.ToolChoice = &s
		}
		if v, ok := env["temperature"]; ok && v != nil {
			if f, ok2 := v.(float64); ok2 {
				r.Temperature = &f
			}
		}
		if v, ok := env["max_tokens"]; ok && v != nil {
			n := intField(env, "max_tokens")
			r.MaxTokens = &n
		}
		if v, ok := env["thinking_budget"]; ok && v != nil {
			n := intField(env, "thinking_budget")
			r.ThinkingBudget = &n
		}
		if err := ing.store.InsertTurn(r); err != nil {
			ing.logger.Printf("insert turn %s: %v", r.TurnID, err)
		}

	case "api_response_meta":
		turnID := strField(env, "turn_id")
		u := TurnUpdate{}
		if v, ok := env["input_tokens"]; ok && v != nil {
			n := intField(env, "input_tokens")
			u.InputTokens = &n
		}
		if v, ok := env["output_tokens"]; ok && v != nil {
			n := intField(env, "output_tokens")
			u.OutputTokens = &n
		}
		if v, ok := env["cache_read_tokens"]; ok && v != nil {
			n := intField(env, "cache_read_tokens")
			u.CacheReadTokens = &n
		}
		if v, ok := env["cache_write_tokens"]; ok && v != nil {
			n := intField(env, "cache_write_tokens")
			u.CacheWriteTokens = &n
		}
		if v, ok := env["stop_reason"]; ok && v != nil {
			s := fmt.Sprintf("%v", v)
			u.StopReason = &s
		}
		if v, ok := env["api_duration_ms"]; ok && v != nil {
			n := intField(env, "api_duration_ms")
			u.APIDurationMs = &n
		}
		if v, ok := env["first_chunk_ms"]; ok && v != nil {
			n := intField(env, "first_chunk_ms")
			u.FirstChunkMs = &n
		}
		if v, ok := env["chunks_received"]; ok && v != nil {
			n := intField(env, "chunks_received")
			u.ChunksReceived = &n
		}
		if err := ing.store.UpdateTurn(turnID, u); err != nil {
			ing.logger.Printf("update turn (api_response_meta) %s: %v", turnID, err)
		}

	case "tool_call":
		// Marshal the tool_input sub-object back to JSON for storage.
		toolInputJSON := "{}"
		if ti, ok := env["tool_input"]; ok && ti != nil {
			if b, err := json.Marshal(ti); err == nil {
				toolInputJSON = string(b)
			}
		}
		// Use provided hash or compute SHA-256 if absent.
		toolInputHash := strField(env, "tool_input_hash")
		if toolInputHash == "" {
			h := sha256.Sum256([]byte(toolInputJSON))
			toolInputHash = fmt.Sprintf("%x", h[:8])
		}
		r := ToolCallRow{
			SessionID:     strField(env, "session_id"),
			TurnID:        strField(env, "turn_id"),
			TurnNumber:    intField(env, "turn_number"),
			Iteration:     intField(env, "iteration"),
			ToolCallID:    strField(env, "tool_call_id"),
			ToolName:      strField(env, "tool_name"),
			ToolInputJSON: toolInputJSON,
			ToolInputHash: toolInputHash,
			TsNS:          int64(intField(env, "ts_ns")),
		}
		if err := ing.store.InsertToolCall(r); err != nil {
			ing.logger.Printf("insert tool call %s: %v", r.ToolCallID, err)
		}

	case "turn_complete":
		turnID := strField(env, "turn_id")
		u := TurnUpdate{}
		if v, ok := env["tool_call_count"]; ok && v != nil {
			n := intField(env, "tool_call_count")
			u.ToolCallCount = &n
		}
		if v, ok := env["thinking_blocks"]; ok && v != nil {
			n := intField(env, "thinking_blocks")
			u.ThinkingBlocks = &n
		}
		if v, ok := env["final_response_text"]; ok && v != nil {
			s := fmt.Sprintf("%v", v)
			u.FinalResponseText = &s
		}
		if v, ok := env["ended_at_ns"]; ok && v != nil {
			ns := int64(intField(env, "ended_at_ns"))
			u.EndedAtNS = &ns
		}
		if err := ing.store.UpdateTurn(turnID, u); err != nil {
			ing.logger.Printf("update turn (turn_complete) %s: %v", turnID, err)
		}

	case "session_end":
		sessionID := strField(env, "session_id")
		endedAtNS := int64(intField(env, "ended_at_ns"))
		totalTurns := intField(env, "total_turns")
		totalToolCalls := intField(env, "total_tool_calls")
		totalInputTokens := intField(env, "total_input_tokens")
		totalOutputTokens := intField(env, "total_output_tokens")
		durationMs := intField(env, "duration_ms")
		if err := ing.store.UpdateSessionEnd(
			sessionID, endedAtNS,
			totalTurns, totalToolCalls,
			totalInputTokens, totalOutputTokens,
			durationMs,
		); err != nil {
			ing.logger.Printf("update session end %s: %v", sessionID, err)
		}

	case "llm_health":
		r := HealthRow{
			SessionID: strField(env, "session_id"),
			TsNS:      int64(intField(env, "ts_ns")),
			Event:     strField(env, "event"),
		}
		if v, ok := env["detail"]; ok && v != nil {
			s := fmt.Sprintf("%v", v)
			r.Detail = &s
		}
		if v, ok := env["value_ms"]; ok && v != nil {
			n := intField(env, "value_ms")
			r.ValueMs = &n
		}
		if err := ing.store.InsertHealth(r); err != nil {
			ing.logger.Printf("insert health event for session %s: %v", r.SessionID, err)
		}

	default:
		ing.logger.Printf("unknown telemetry event type: %q", evtType)
	}
}

// strField returns env[key] as a string, or "" if absent or not a string.
func strField(env map[string]any, key string) string {
	v, ok := env[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return fmt.Sprintf("%v", v)
	}
	return s
}

// intField returns env[key] as an int.
// JSON numbers decode to float64; this function handles that transparently.
func intField(env map[string]any, key string) int {
	v, ok := env[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	}
	return 0
}

// boolField returns env[key] as a bool, or false if absent.
func boolField(env map[string]any, key string) bool {
	v, ok := env[key]
	if !ok || v == nil {
		return false
	}
	b, ok := v.(bool)
	return ok && b
}
