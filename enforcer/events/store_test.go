package events

import (
	"path/filepath"
	"strings"
	"testing"

	"agentedr/enforcer/types"
)

func TestInv10_StoreUsesWALAndAppendInsert(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "events.db")
	store, err := NewSQLite(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	mode, err := store.JournalMode()
	if err != nil {
		t.Fatalf("journal mode: %v", err)
	}
	if strings.ToLower(mode) != "wal" {
		t.Fatalf("expected WAL mode, got %s", mode)
	}
	syncMode, err := store.SynchronousMode()
	if err != nil {
		t.Fatalf("synchronous mode: %v", err)
	}
	if syncMode != "NORMAL" {
		t.Fatalf("expected synchronous NORMAL, got %s", syncMode)
	}
	pages, err := store.AutoCheckpointPages()
	if err != nil {
		t.Fatalf("wal_autocheckpoint: %v", err)
	}
	if pages != 1000 {
		t.Fatalf("expected wal_autocheckpoint=1000, got %d", pages)
	}

	ev := &types.Event{
		EventID:     "e-1",
		TimestampNS: 1,
		SessionID:   "s-1",
		EventType:   "exec",
	}
	if err := store.Insert(ev, types.Decision{Verdict: types.VerdictDeny}); err != nil {
		t.Fatalf("insert event: %v", err)
	}
	count, err := store.Count()
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 row, got %d", count)
	}

	if _, err := store.CheckpointPassive(); err != nil {
		t.Fatalf("checkpoint passive: %v", err)
	}
	size, err := store.WALFileSizeBytes()
	if err != nil {
		t.Fatalf("wal file size: %v", err)
	}
	if size < 0 {
		t.Fatalf("wal size must be non-negative, got %d", size)
	}
}

func TestInsertObserverHealth(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "events.db")
	store, err := NewSQLite(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	eventID, err := store.InsertObserverHealth("ebpf/noop", "ok", "heartbeat", map[string]any{"loss_ringbuf": 0})
	if err != nil {
		t.Fatalf("insert observer health: %v", err)
	}
	decision, err := store.DecisionByEventID(eventID)
	if err != nil {
		t.Fatalf("query observer health decision: %v", err)
	}
	if decision.Verdict != types.VerdictAllow {
		t.Fatalf("expected ALLOW decision for observer health, got %s", decision.Verdict)
	}
	if decision.RuleID != "observer-health" {
		t.Fatalf("expected observer-health rule, got %s", decision.RuleID)
	}
}

func TestInsertSecurityEvent(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "events.db")
	store, err := NewSQLite(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	eventID, err := store.InsertSecurityEvent("security_unattested_process", "ebpf/ringperf", "unmatched kernel event", map[string]any{
		"pid": int64(1234),
	})
	if err != nil {
		t.Fatalf("insert security event: %v", err)
	}
	decision, err := store.DecisionByEventID(eventID)
	if err != nil {
		t.Fatalf("query security decision: %v", err)
	}
	if decision.Verdict != types.VerdictDeny {
		t.Fatalf("expected DENY decision for security event, got %s", decision.Verdict)
	}
	if decision.RuleID != "observer-correlation" {
		t.Fatalf("expected observer-correlation rule, got %s", decision.RuleID)
	}
}
