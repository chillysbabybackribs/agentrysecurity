package session

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"agentedr/enforcer/types"
	"github.com/golang-jwt/jwt/v5"
)

func TestInv04_NoAttestationMeansBlockHard(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	m := NewManager(pub)
	event := &types.Event{
		AgentID:   "agent-1",
		SessionID: "session-1",
		SeqNo:     1,
	}
	decision := m.ValidateAndTrack(event)
	if decision.Verdict != types.VerdictBlockHard {
		t.Fatalf("expected BLOCK_HARD, got %s", decision.Verdict)
	}
}

func TestInv05_SeqReplayMeansBlockHard(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	m := NewManager(pub)

	token := mustSign(t, priv, "agent-1", "session-1", "jti-1")
	ev1 := &types.Event{
		AgentID:          "agent-1",
		SessionID:        "session-1",
		SeqNo:            1,
		AttestationToken: token,
	}
	if decision := m.ValidateAndTrack(ev1); decision.Verdict != types.VerdictAllow {
		t.Fatalf("expected ALLOW on first event, got %s", decision.Verdict)
	}

	evReplay := &types.Event{
		AgentID:          "agent-1",
		SessionID:        "session-1",
		SeqNo:            1,
		AttestationToken: token,
	}
	decision := m.ValidateAndTrack(evReplay)
	if decision.Verdict != types.VerdictBlockHard {
		t.Fatalf("expected BLOCK_HARD on replay, got %s", decision.Verdict)
	}
}

func TestInv03_BlockHardIsTerminal(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	m := NewManager(pub)
	_ = m.ValidateAndTrack(&types.Event{
		AgentID:          "agent-1",
		SessionID:        "session-1",
		SeqNo:            1,
		AttestationToken: mustSign(t, priv, "agent-1", "session-1", "jti-1"),
	})
	_ = m.ValidateAndTrack(&types.Event{
		AgentID:          "agent-1",
		SessionID:        "session-1",
		SeqNo:            3, // gap -> BLOCK_HARD
		AttestationToken: mustSign(t, priv, "agent-1", "session-1", "jti-2"),
	})

	decision := m.ValidateAndTrack(&types.Event{
		AgentID:          "agent-1",
		SessionID:        "session-1",
		SeqNo:            4,
		AttestationToken: mustSign(t, priv, "agent-1", "session-1", "jti-3"),
	})
	if decision.Verdict != types.VerdictBlockHard {
		t.Fatalf("expected terminal BLOCK_HARD, got %s", decision.Verdict)
	}
}

func TestCapabilityCeiling_NetworkDeniedWhenDisabled(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	m := NewManager(pub)
	start := m.ValidateAndTrack(&types.Event{
		AgentID:          "agent-1",
		SessionID:        "session-1",
		EventType:        "session_start",
		SeqNo:            1,
		AttestationToken: mustSign(t, priv, "agent-1", "session-1", "jti-1"),
		Action: map[string]any{
			"capabilities": map[string]any{
				"network":    false,
				"fs_write":   true,
				"fs_scope":   "/workspace/project",
				"exec_allow": []any{"/usr/bin/python3"},
			},
		},
	})
	if start.Verdict != types.VerdictAllow {
		t.Fatalf("expected ALLOW for session_start, got %s", start.Verdict)
	}

	decision := m.ValidateAndTrack(&types.Event{
		AgentID:          "agent-1",
		SessionID:        "session-1",
		EventType:        "net_connect",
		SeqNo:            2,
		AttestationToken: mustSign(t, priv, "agent-1", "session-1", "jti-2"),
		Action: map[string]any{
			"dst_host": "example.com",
		},
	})
	if decision.Verdict != types.VerdictDeny {
		t.Fatalf("expected DENY for network when disabled, got %s", decision.Verdict)
	}
	if decision.RuleID != "cap-network-disabled" {
		t.Fatalf("expected cap-network-disabled, got %s", decision.RuleID)
	}
}

func TestCapabilityCeiling_FileWriteOutsideScopeDenied(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	m := NewManager(pub)
	_ = m.ValidateAndTrack(&types.Event{
		AgentID:          "agent-1",
		SessionID:        "session-2",
		EventType:        "session_start",
		SeqNo:            1,
		AttestationToken: mustSign(t, priv, "agent-1", "session-2", "jti-1"),
		Action: map[string]any{
			"capabilities": map[string]any{
				"network":  false,
				"fs_write": true,
				"fs_scope": "/workspace/project",
			},
		},
	})

	decision := m.ValidateAndTrack(&types.Event{
		AgentID:          "agent-1",
		SessionID:        "session-2",
		EventType:        "file_write",
		SeqNo:            2,
		AttestationToken: mustSign(t, priv, "agent-1", "session-2", "jti-2"),
		Action: map[string]any{
			"path": "/tmp/out.txt",
		},
	})
	if decision.Verdict != types.VerdictDeny {
		t.Fatalf("expected DENY for out-of-scope write, got %s", decision.Verdict)
	}
	if decision.RuleID != "cap-fs-scope" {
		t.Fatalf("expected cap-fs-scope, got %s", decision.RuleID)
	}
}

func TestCapabilityCeiling_ExecNotInAllowlistDenied(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	m := NewManager(pub)
	_ = m.ValidateAndTrack(&types.Event{
		AgentID:          "agent-1",
		SessionID:        "session-3",
		EventType:        "session_start",
		SeqNo:            1,
		AttestationToken: mustSign(t, priv, "agent-1", "session-3", "jti-1"),
		Action: map[string]any{
			"capabilities": map[string]any{
				"network":    false,
				"fs_write":   true,
				"fs_scope":   "/workspace/project",
				"exec_allow": []any{"/usr/bin/python3"},
			},
		},
	})

	decision := m.ValidateAndTrack(&types.Event{
		AgentID:          "agent-1",
		SessionID:        "session-3",
		EventType:        "exec",
		SeqNo:            2,
		AttestationToken: mustSign(t, priv, "agent-1", "session-3", "jti-2"),
		Action: map[string]any{
			"exe": "/usr/bin/git",
		},
	})
	if decision.Verdict != types.VerdictDeny {
		t.Fatalf("expected DENY for exec not in allowlist, got %s", decision.Verdict)
	}
	if decision.RuleID != "cap-exec-not-allowed" {
		t.Fatalf("expected cap-exec-not-allowed, got %s", decision.RuleID)
	}
}

func TestJWTClaimHardening_RequiresAudienceTypAndJTI(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	m := NewManager(pub)
	// Missing audience and typ.
	token := mustSignRaw(t, priv, Claims{
		SID: "session-4",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "agent-1",
			ID:        "jti-1",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}, "")
	decision := m.ValidateAndTrack(&types.Event{
		AgentID:          "agent-1",
		SessionID:        "session-4",
		EventType:        "exec",
		SeqNo:            1,
		AttestationToken: token,
	})
	if decision.Verdict != types.VerdictBlockHard {
		t.Fatalf("expected BLOCK_HARD for missing aud/typ, got %s", decision.Verdict)
	}
}

func mustSign(t *testing.T, priv ed25519.PrivateKey, sub, sid, jti string) string {
	t.Helper()
	claims := Claims{
		SID: sid,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   sub,
			Audience:  jwt.ClaimStrings{expectedAudience},
			ID:        jti,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	return mustSignRaw(t, priv, claims, expectedTokenTyp)
}

func mustSignRaw(t *testing.T, priv ed25519.PrivateKey, claims Claims, typ string) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	if typ != "" {
		token.Header["typ"] = typ
	}
	signed, err := token.SignedString(priv)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}
