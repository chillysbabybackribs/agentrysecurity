package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strconv"
	"time"

	"agentedr/enforcer/types"
	_ "github.com/mattn/go-sqlite3"
)

type EnforcerMeta struct {
	StartedAt    time.Time
	SocketPath   string
	PolicyID     string
	PolicyHash   string
	ObserverMode string
}

type Server struct {
	db        *sql.DB
	metricsDB *sql.DB // metrics.db, may be nil if not configured
	bus       *EventBus
	meta      EnforcerMeta
	logger    *log.Logger
	static    fs.FS
}

func NewSQLiteDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, fmt.Errorf("open console db: %w", err)
	}
	db.SetMaxOpenConns(1) // SQLite WAL: one writer, multiple readers fine
	return db, nil
}

func NewServer(db *sql.DB, metricsDB *sql.DB, bus *EventBus, meta EnforcerMeta, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.Default()
	}
	return &Server{db: db, metricsDB: metricsDB, bus: bus, meta: meta, logger: logger}
}

func (s *Server) SetStatic(f fs.FS) { s.static = f }

func (s *Server) Serve(ctx context.Context, addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/events", s.handleEvents)
	mux.HandleFunc("/api/events/stream", s.handleStream)
	mux.HandleFunc("/api/alerts", s.handleAlerts)
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/sessions", s.handleSessions)

	if s.static != nil {
		sub, err := fs.Sub(s.static, "ui/dist")
		if err == nil {
			fh := http.FileServer(http.FS(sub))
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				if _, err := sub.Open(r.URL.Path[1:]); err != nil {
					r.URL.Path = "/"
				}
				fh.ServeHTTP(w, r)
			})
		}
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("console listen %s: %w", addr, err)
	}

	srv := &http.Server{Handler: mux}
	s.logger.Printf("console UI → http://%s", addr)

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// ── handlers ──────────────────────────────────────────────────────────────

func cors(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
}

type eventRow struct {
	EventID     string          `json:"event_id"`
	TimestampNS int64           `json:"timestamp_ns"`
	SessionID   string          `json:"session_id"`
	EventType   string          `json:"event_type"`
	Verdict     string          `json:"verdict"`
	RuleID      string          `json:"rule_id"`
	Reason      string          `json:"reason"`
	Payload     json.RawMessage `json:"payload"`
}

func (s *Server) queryRows(ctx context.Context, query string, args ...any) ([]eventRow, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []eventRow
	for rows.Next() {
		var r eventRow
		var p string
		if err := rows.Scan(&r.EventID, &r.TimestampNS, &r.SessionID, &r.EventType, &r.Verdict, &r.RuleID, &r.Reason, &p); err != nil {
			continue
		}
		r.Payload = json.RawMessage(p)
		out = append(out, r)
	}
	if out == nil {
		out = []eventRow{}
	}
	return out, nil
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	cors(w)
	w.Header().Set("Content-Type", "application/json")

	limit := 200
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	verdict := r.URL.Query().Get("verdict")
	evType := r.URL.Query().Get("event_type")

	var (
		q    string
		args []any
	)
	switch {
	case verdict != "" && evType != "":
		q = `SELECT event_id,timestamp_ns,session_id,event_type,verdict,rule_id,reason,payload_json FROM events WHERE verdict=? AND event_type=? ORDER BY id DESC LIMIT ?`
		args = []any{verdict, evType, limit}
	case verdict != "":
		q = `SELECT event_id,timestamp_ns,session_id,event_type,verdict,rule_id,reason,payload_json FROM events WHERE verdict=? ORDER BY id DESC LIMIT ?`
		args = []any{verdict, limit}
	case evType != "":
		q = `SELECT event_id,timestamp_ns,session_id,event_type,verdict,rule_id,reason,payload_json FROM events WHERE event_type=? ORDER BY id DESC LIMIT ?`
		args = []any{evType, limit}
	default:
		q = `SELECT event_id,timestamp_ns,session_id,event_type,verdict,rule_id,reason,payload_json FROM events ORDER BY id DESC LIMIT ?`
		args = []any{limit}
	}

	rows, err := s.queryRows(r.Context(), q, args...)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	_ = json.NewEncoder(w).Encode(rows)
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	cors(w)
	w.Header().Set("Content-Type", "application/json")

	rows, err := s.queryRows(r.Context(),
		`SELECT event_id,timestamp_ns,session_id,event_type,verdict,rule_id,reason,payload_json
		 FROM events
		 WHERE verdict IN ('DENY','BLOCK_HARD') OR event_type IN ('security_unattested_process','observer_health')
		 ORDER BY id DESC LIMIT 200`)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	_ = json.NewEncoder(w).Encode(rows)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	cors(w)
	w.Header().Set("Content-Type", "application/json")

	var total, allow, deny, block int
	_ = s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM events`).Scan(&total)
	_ = s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM events WHERE verdict='ALLOW'`).Scan(&allow)
	_ = s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM events WHERE verdict='DENY'`).Scan(&deny)
	_ = s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM events WHERE verdict='BLOCK_HARD'`).Scan(&block)

	var dbSize int64
	_ = s.db.QueryRowContext(r.Context(), `SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()`).Scan(&dbSize)

	type resp struct {
		Status       string    `json:"status"`
		Timestamp    time.Time `json:"timestamp"`
		UptimeS      float64   `json:"uptime_seconds"`
		TotalEvents  int       `json:"total_events"`
		AllowCount   int       `json:"allow_count"`
		DenyCount    int       `json:"deny_count"`
		BlockCount   int       `json:"block_count"`
		DBSizeBytes  int64     `json:"db_size_bytes"`
		PolicyID     string    `json:"policy_id"`
		PolicyHash   string    `json:"policy_hash"`
		ObserverMode string    `json:"observer_mode"`
		SocketPath   string    `json:"socket_path"`
	}
	_ = json.NewEncoder(w).Encode(resp{
		Status:       "ok",
		Timestamp:    time.Now(),
		UptimeS:      time.Since(s.meta.StartedAt).Seconds(),
		TotalEvents:  total,
		AllowCount:   allow,
		DenyCount:    deny,
		BlockCount:   block,
		DBSizeBytes:  dbSize,
		PolicyID:     s.meta.PolicyID,
		PolicyHash:   s.meta.PolicyHash,
		ObserverMode: s.meta.ObserverMode,
		SocketPath:   s.meta.SocketPath,
	})
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	cors(w)

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", 500)
		return
	}

	ch := s.bus.Subscribe()
	defer s.bus.Unsubscribe(ch)

	for {
		select {
		case msg := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", msg)
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	cors(w)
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
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	type SessionSummary struct {
		SessionID         string `json:"session_id"`
		AgentID           string `json:"agent_id"`
		Model             string `json:"model"`
		Provider          string `json:"provider"`
		StartedAtNS       int64  `json:"started_at_ns"`
		EndedAtNS         *int64 `json:"ended_at_ns"`
		TotalTurns        int    `json:"total_turns"`
		TotalToolCalls    int    `json:"total_tool_calls"`
		TotalInputTokens  int    `json:"total_input_tokens"`
		TotalOutputTokens int    `json:"total_output_tokens"`
		DurationMs        *int64 `json:"duration_ms"`
	}

	var sessions []SessionSummary
	for rows.Next() {
		var s SessionSummary
		if err := rows.Scan(
			&s.SessionID, &s.AgentID, &s.Model, &s.Provider,
			&s.StartedAtNS, &s.EndedAtNS,
			&s.TotalTurns, &s.TotalToolCalls,
			&s.TotalInputTokens, &s.TotalOutputTokens,
			&s.DurationMs,
		); err != nil {
			continue
		}
		sessions = append(sessions, s)
	}
	if sessions == nil {
		sessions = []SessionSummary{}
	}
	writeJSON(w, sessions)
}

// ── EventBus ──────────────────────────────────────────────────────────────

type sseMsg struct {
	EventID     string `json:"event_id"`
	TimestampNS int64  `json:"timestamp_ns"`
	SessionID   string `json:"session_id"`
	EventType   string `json:"event_type"`
	Verdict     string `json:"verdict"`
	RuleID      string `json:"rule_id"`
	Reason      string `json:"reason"`
}

func (b *EventBus) Publish(event *types.Event, decision types.Decision) {
	if event == nil {
		return
	}
	msg := sseMsg{
		EventID:     event.EventID,
		TimestampNS: event.TimestampNS,
		SessionID:   event.SessionID,
		EventType:   event.EventType,
		Verdict:     string(decision.Verdict),
		RuleID:      decision.RuleID,
		Reason:      decision.Reason,
	}
	data, err := json.Marshal(msg)
	if err != nil {
		return
	}
	b.publish(data)
}
