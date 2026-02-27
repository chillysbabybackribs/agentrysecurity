// Package console provides the management console HTTP server.
// It is embedded in the enforcer daemon and serves on localhost only.
package console

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync"
	"time"

	"agentedr/enforcer/events"
	"agentedr/enforcer/types"
)

// EventStore is the subset of events.Store methods the console needs.
type EventStore interface {
	List(opts events.QueryOptions) ([]events.QueryRow, error)
	SinceID(afterID int64, limit int) ([]events.QueryRow, error)
	TotalCount() (int64, error)
	AlertCount() (int64, error)
	VerdictCounts() (map[string]int64, error)
	WALFileSizeBytes() (int64, error)
	DBPath() string
}

// Server is the management console HTTP server.
type Server struct {
	addr    string
	store   EventStore
	logger  *log.Logger
	started time.Time

	// SSE broadcast
	subs   map[chan []byte]struct{}
	subsMu sync.Mutex
}

// NewServer creates a Server. addr is "host:port", e.g. "127.0.0.1:8080".
func NewServer(addr string, store EventStore, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(os.Stderr, "console ", log.LstdFlags)
	}
	return &Server{
		addr:    addr,
		store:   store,
		logger:  logger,
		started: time.Now(),
		subs:    make(map[chan []byte]struct{}),
	}
}

// Serve starts the HTTP server and blocks until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/events", s.handleEvents)
	mux.HandleFunc("/api/events/stream", s.handleSSE)
	mux.HandleFunc("/api/alerts", s.handleAlerts)
	mux.HandleFunc("/", s.handleSPA)

	srv := &http.Server{
		Addr:        s.addr,
		Handler:     withCORS(mux),
		ReadTimeout: 30 * time.Second,
	}

	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("console listen %s: %w", s.addr, err)
	}

	s.logger.Printf("console ready → http://%s", s.addr)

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

// Broadcast sends a new event to all connected SSE subscribers.
// Must be non-blocking — called from the enforcer's hot path.
func (s *Server) Broadcast(event *types.Event, decision types.Decision) {
	row := events.QueryRow{
		EventID:     event.EventID,
		TimestampNS: event.TimestampNS,
		SessionID:   event.SessionID,
		EventType:   event.EventType,
		Verdict:     string(decision.Verdict),
		RuleID:      decision.RuleID,
		RuleVersion: decision.RuleVersion,
		Reason:      decision.Reason,
	}
	b, err := json.Marshal(row)
	if err != nil {
		return
	}
	msg := append([]byte("data: "), b...)
	msg = append(msg, '\n', '\n')

	s.subsMu.Lock()
	defer s.subsMu.Unlock()
	for ch := range s.subs {
		select {
		case ch <- msg:
		default:
			// slow subscriber — drop rather than block enforcer
		}
	}
}

func (s *Server) subscribe() chan []byte {
	ch := make(chan []byte, 64)
	s.subsMu.Lock()
	s.subs[ch] = struct{}{}
	s.subsMu.Unlock()
	return ch
}

func (s *Server) unsubscribe(ch chan []byte) {
	s.subsMu.Lock()
	delete(s.subs, ch)
	s.subsMu.Unlock()
}

// --- handlers ---

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	total, _ := s.store.TotalCount()
	alerts, _ := s.store.AlertCount()
	verdicts, _ := s.store.VerdictCounts()
	walBytes, _ := s.store.WALFileSizeBytes()

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	s.subsMu.Lock()
	sseClients := len(s.subs)
	s.subsMu.Unlock()

	writeJSON(w, map[string]any{
		"status":         "ok",
		"uptime_seconds": time.Since(s.started).Seconds(),
		"total_events":   total,
		"alert_count":    alerts,
		"verdict_counts": verdicts,
		"wal_bytes":      walBytes,
		"db_path":        s.store.DBPath(),
		"goroutines":     runtime.NumGoroutine(),
		"heap_alloc_mb":  float64(mem.HeapAlloc) / 1024 / 1024,
		"sse_clients":    sseClients,
	})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	q := r.URL.Query()
	opts := events.QueryOptions{
		SessionID: q.Get("session_id"),
		Limit:     parseIntQ(q.Get("limit"), 200),
		Offset:    parseIntQ(q.Get("offset"), 0),
	}
	if v := q.Get("verdict"); v != "" {
		opts.Verdicts = []string{v}
	}

	rows, err := s.store.List(opts)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if rows == nil {
		rows = []events.QueryRow{}
	}
	writeJSON(w, map[string]any{"events": rows, "count": len(rows)})
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	q := r.URL.Query()
	opts := events.QueryOptions{
		Verdicts:  []string{"DENY", "BLOCK_HARD"},
		SessionID: q.Get("session_id"),
		Limit:     parseIntQ(q.Get("limit"), 200),
		Offset:    parseIntQ(q.Get("offset"), 0),
	}

	rows, err := s.store.List(opts)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if rows == nil {
		rows = []events.QueryRow{}
	}
	total, _ := s.store.AlertCount()
	writeJSON(w, map[string]any{"alerts": rows, "count": len(rows), "total": total})
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	fmt.Fprintf(w, ": connected\n\n")
	flusher.Flush()

	ch := s.subscribe()
	defer s.unsubscribe(ch)

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case msg, ok := <-ch:
			if !ok {
				return
			}
			w.Write(msg)
			flusher.Flush()
		case <-ticker.C:
			fmt.Fprintf(w, ": heartbeat\n\n")
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

//go:embed ui/index.html
var indexHTML []byte

// handleSPA serves the embedded management console UI.
func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(indexHTML)
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func withCORS(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func parseIntQ(s string, def int) int {
	if s == "" {
		return def
	}
	var n int
	fmt.Sscanf(s, "%d", &n)
	if n <= 0 {
		return def
	}
	return n
}
