package ipc

import (
	"testing"
	"time"

	"agentedr/enforcer/types"
)

type panicEvaluator struct{}

func (panicEvaluator) Evaluate(event *types.Event) types.Decision {
	panic("boom")
}

type allowSessions struct{}

func (allowSessions) ValidateAndTrack(event *types.Event) types.Decision {
	return types.Decision{Verdict: types.VerdictAllow, RuleID: "session"}
}

type inMemoryStore struct {
	items []types.Decision
}

func (s *inMemoryStore) Insert(event *types.Event, decision types.Decision) error {
	s.items = append(s.items, decision)
	return nil
}

func TestInv01_PolicyEngineCrashFallsBackToDeny(t *testing.T) {
	store := &inMemoryStore{}
	srv := NewServer(
		"/tmp/unused.sock",
		50*time.Millisecond,
		panicEvaluator{},
		allowSessions{},
		store,
		nil,
	)
	decision := srv.ProcessEvent(&types.Event{
		EventID:   "e-1",
		SessionID: "s-1",
		EventType: "exec",
	})

	if decision.Verdict != types.VerdictDeny {
		t.Fatalf("expected DENY, got %s", decision.Verdict)
	}
	if decision.RuleID != "fail-closed" {
		t.Fatalf("expected fail-closed rule, got %s", decision.RuleID)
	}
}

func TestPeerBinding_MismatchBlocksHard(t *testing.T) {
	srv := NewServer("/tmp/unused.sock", 50*time.Millisecond, panicEvaluator{}, allowSessions{}, &inMemoryStore{}, nil)
	event := &types.Event{
		EventType: "exec",
		Action: map[string]any{
			"pid": int64(99999),
		},
	}
	decision := srv.enforcePeerBinding(event, &peerCred{pid: 12345, uid: 1000, gid: 1000})
	if decision == nil {
		t.Fatal("expected peer mismatch decision, got nil")
	}
	if decision.Verdict != types.VerdictBlockHard {
		t.Fatalf("expected BLOCK_HARD, got %s", decision.Verdict)
	}
	if decision.RuleID != "peer-cred-mismatch" {
		t.Fatalf("expected peer-cred-mismatch, got %s", decision.RuleID)
	}
}

func TestPeerBinding_AttachesPeerMetadata(t *testing.T) {
	srv := NewServer("/tmp/unused.sock", 50*time.Millisecond, panicEvaluator{}, allowSessions{}, &inMemoryStore{}, nil)
	event := &types.Event{
		EventType: "exec",
		Action: map[string]any{
			"pid": int64(2222),
		},
	}
	decision := srv.enforcePeerBinding(event, &peerCred{pid: 2222, uid: 1000, gid: 1000})
	if decision != nil {
		t.Fatalf("expected nil decision, got %v", decision)
	}
	if event.Action["peer_pid"] != int64(2222) {
		t.Fatalf("expected peer_pid=2222, got %v", event.Action["peer_pid"])
	}
	if event.Action["peer_uid"] != int64(1000) {
		t.Fatalf("expected peer_uid=1000, got %v", event.Action["peer_uid"])
	}
	if event.Action["peer_gid"] != int64(1000) {
		t.Fatalf("expected peer_gid=1000, got %v", event.Action["peer_gid"])
	}
}
