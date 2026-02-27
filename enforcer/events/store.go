package events

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"agentedr/enforcer/types"
	_ "github.com/mattn/go-sqlite3"
)

type Store struct {
	db     *sql.DB
	dbPath string
}

func NewSQLite(path string) (*Store, error) {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA journal_mode=WAL;`); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Explicit durability policy for WAL mode.
	if _, err := db.Exec(`PRAGMA synchronous=NORMAL;`); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Periodic automatic checkpoint to bound WAL growth.
	if _, err := db.Exec(`PRAGMA wal_autocheckpoint=1000;`); err != nil {
		_ = db.Close()
		return nil, err
	}
	const schema = `
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT NOT NULL UNIQUE,
  timestamp_ns INTEGER NOT NULL,
  session_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  verdict TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  rule_version TEXT NOT NULL,
  reason TEXT NOT NULL,
  payload_json TEXT NOT NULL
);`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, dbPath: path}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Insert(event *types.Event, decision types.Decision) error {
	payload, err := json.Marshal(map[string]any{
		"event":    event,
		"decision": decision,
	})
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO events(event_id, timestamp_ns, session_id, event_type, verdict, rule_id, rule_version, reason, payload_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		event.EventID,
		event.TimestampNS,
		event.SessionID,
		event.EventType,
		string(decision.Verdict),
		decision.RuleID,
		decision.RuleVersion,
		decision.Reason,
		string(payload),
	)
	return err
}

func (s *Store) Count() (int, error) {
	row := s.db.QueryRow(`SELECT COUNT(*) FROM events`)
	var n int
	if err := row.Scan(&n); err != nil {
		return 0, fmt.Errorf("count events: %w", err)
	}
	return n, nil
}

func (s *Store) JournalMode() (string, error) {
	row := s.db.QueryRow(`PRAGMA journal_mode;`)
	var mode string
	if err := row.Scan(&mode); err != nil {
		return "", err
	}
	return mode, nil
}

func (s *Store) SynchronousMode() (string, error) {
	row := s.db.QueryRow(`PRAGMA synchronous;`)
	var v int
	if err := row.Scan(&v); err != nil {
		return "", err
	}
	switch v {
	case 0:
		return "OFF", nil
	case 1:
		return "NORMAL", nil
	case 2:
		return "FULL", nil
	case 3:
		return "EXTRA", nil
	default:
		return fmt.Sprintf("UNKNOWN(%d)", v), nil
	}
}

func (s *Store) AutoCheckpointPages() (int, error) {
	row := s.db.QueryRow(`PRAGMA wal_autocheckpoint;`)
	var pages int
	if err := row.Scan(&pages); err != nil {
		return 0, err
	}
	return pages, nil
}

type CheckpointStats struct {
	Busy       int
	LogFrames  int
	CkptFrames int
}

func (s *Store) CheckpointPassive() (CheckpointStats, error) {
	row := s.db.QueryRow(`PRAGMA wal_checkpoint(PASSIVE);`)
	var stats CheckpointStats
	if err := row.Scan(&stats.Busy, &stats.LogFrames, &stats.CkptFrames); err != nil {
		return CheckpointStats{}, err
	}
	return stats, nil
}

func (s *Store) WALFileSizeBytes() (int64, error) {
	info, err := os.Stat(s.dbPath + "-wal")
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	return info.Size(), nil
}

func (s *Store) DBPath() string {
	return filepath.Clean(s.dbPath)
}

func (s *Store) DecisionByEventID(eventID string) (types.Decision, error) {
	row := s.db.QueryRow(`SELECT verdict, rule_id, rule_version, reason FROM events WHERE event_id = ?`, eventID)
	var verdict, ruleID, ruleVersion, reason string
	if err := row.Scan(&verdict, &ruleID, &ruleVersion, &reason); err != nil {
		return types.Decision{}, fmt.Errorf("query decision by event_id %s: %w", eventID, err)
	}
	return types.Decision{
		Verdict:     types.Verdict(verdict),
		RuleID:      ruleID,
		RuleVersion: ruleVersion,
		Reason:      reason,
	}, nil
}

func (s *Store) InsertObserverHealth(source, status, message string, details map[string]any) (string, error) {
	eventID, err := randomEventID()
	if err != nil {
		return "", err
	}
	event := &types.Event{
		SchemaVersion: "1.0",
		EventID:       eventID,
		EventType:     "observer_health",
		TimestampNS:   time.Now().UnixNano(),
		HostID:        "local",
		AgentID:       "system",
		SessionID:     "observer",
		SeqNo:         0,
		Nonce:         "",
		Action: map[string]any{
			"source":  source,
			"status":  status,
			"message": message,
			"details": details,
		},
	}
	decision := types.Decision{
		Verdict:     types.VerdictAllow,
		RuleID:      "observer-health",
		RuleVersion: "system",
		Reason:      "observer telemetry",
	}
	if err := s.Insert(event, decision); err != nil {
		return "", err
	}
	return eventID, nil
}

func (s *Store) InsertSecurityEvent(eventType, source, message string, action map[string]any) (string, error) {
	eventID, err := randomEventID()
	if err != nil {
		return "", err
	}
	if action == nil {
		action = map[string]any{}
	}
	action["source"] = source
	action["message"] = message

	event := &types.Event{
		SchemaVersion: "1.0",
		EventID:       eventID,
		EventType:     eventType,
		TimestampNS:   time.Now().UnixNano(),
		HostID:        "local",
		AgentID:       "system",
		SessionID:     "observer",
		SeqNo:         0,
		Nonce:         "",
		Action:        action,
	}
	decision := types.Decision{
		Verdict:     types.VerdictDeny,
		RuleID:      "observer-correlation",
		RuleVersion: "system",
		Reason:      "correlation security alert",
	}
	if err := s.Insert(event, decision); err != nil {
		return "", err
	}
	return eventID, nil
}

// QueryRow represents a single event row returned by query methods.
type QueryRow struct {
	ID          int64  `json:"id"`
	EventID     string `json:"event_id"`
	TimestampNS int64  `json:"timestamp_ns"`
	SessionID   string `json:"session_id"`
	EventType   string `json:"event_type"`
	Verdict     string `json:"verdict"`
	RuleID      string `json:"rule_id"`
	RuleVersion string `json:"rule_version"`
	Reason      string `json:"reason"`
	PayloadJSON string `json:"payload_json"`
}

// QueryOptions filters for List/Alerts queries.
type QueryOptions struct {
	Verdicts  []string // filter by verdict values; empty = all
	SessionID string   // filter by session_id; empty = all
	AgentID   string   // filter by agent_id in payload; empty = all
	Limit     int      // 0 = default 200
	Offset    int
}

// List returns events matching opts in reverse-chronological order.
func (s *Store) List(opts QueryOptions) ([]QueryRow, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = 200
	}

	query := `SELECT id, event_id, timestamp_ns, session_id, event_type, verdict, rule_id, rule_version, reason, payload_json FROM events`
	var args []any
	var clauses []string

	if len(opts.Verdicts) > 0 {
		placeholders := make([]string, len(opts.Verdicts))
		for i, v := range opts.Verdicts {
			placeholders[i] = "?"
			args = append(args, v)
		}
		clauses = append(clauses, "verdict IN ("+strings.Join(placeholders, ",")+")")
	}
	if opts.SessionID != "" {
		clauses = append(clauses, "session_id = ?")
		args = append(args, opts.SessionID)
	}

	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, opts.Offset)

	return s.scanRows(query, args...)
}

// TotalCount returns total number of events.
func (s *Store) TotalCount() (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&n)
	return n, err
}

// AlertCount returns count of DENY + BLOCK_HARD events.
func (s *Store) AlertCount() (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT COUNT(*) FROM events WHERE verdict IN ('DENY','BLOCK_HARD')`).Scan(&n)
	return n, err
}

// VerdictCounts returns a map of verdict → count.
func (s *Store) VerdictCounts() (map[string]int64, error) {
	rows, err := s.db.Query(`SELECT verdict, COUNT(*) FROM events GROUP BY verdict`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var verdict string
		var cnt int64
		if err := rows.Scan(&verdict, &cnt); err != nil {
			return nil, err
		}
		out[verdict] = cnt
	}
	return out, rows.Err()
}

// SinceID returns events with id > afterID, up to limit, oldest-first (for SSE streaming).
func (s *Store) SinceID(afterID int64, limit int) ([]QueryRow, error) {
	if limit <= 0 {
		limit = 100
	}
	query := `SELECT id, event_id, timestamp_ns, session_id, event_type, verdict, rule_id, rule_version, reason, payload_json FROM events WHERE id > ? ORDER BY id ASC LIMIT ?`
	return s.scanRows(query, afterID, limit)
}

func (s *Store) scanRows(query string, args ...any) ([]QueryRow, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueryRow
	for rows.Next() {
		var r QueryRow
		if err := rows.Scan(&r.ID, &r.EventID, &r.TimestampNS, &r.SessionID, &r.EventType, &r.Verdict, &r.RuleID, &r.RuleVersion, &r.Reason, &r.PayloadJSON); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func randomEventID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "obs-" + hex.EncodeToString(b[:]), nil
}
