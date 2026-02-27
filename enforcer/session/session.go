package session

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"agentedr/enforcer/types"
	"github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	SID string `json:"sid"`
	jwt.RegisteredClaims
}

type state struct {
	lastSeq      int64
	blocked      bool
	capabilities *capabilityCeiling
	seenJTI      map[string]struct{}
}

type capabilityCeiling struct {
	Network   bool
	FSWrite   bool
	FSScope   string
	ExecAllow map[string]struct{}
}

type Manager struct {
	mu     sync.Mutex
	pubKey ed25519.PublicKey
	bySID  map[string]*state
}

const (
	expectedAudience = "agentedr-enforcer"
	expectedTokenTyp = "at+jwt"
)

func NewManager(pubKey ed25519.PublicKey) *Manager {
	return &Manager{
		pubKey: pubKey,
		bySID:  make(map[string]*state),
	}
}

func (m *Manager) ValidateAndTrack(event *types.Event) types.Decision {
	m.mu.Lock()
	defer m.mu.Unlock()

	st, ok := m.bySID[event.SessionID]
	if ok && st.blocked {
		return blockHard("session already blocked", "session-blocked")
	}

	if event.AttestationToken == "" {
		m.block(event.SessionID, event.SeqNo)
		return blockHard("missing attestation token", "missing-attestation")
	}

	claims, err := m.verifyToken(event)
	if err != nil {
		m.block(event.SessionID, event.SeqNo)
		return blockHard(err.Error(), "invalid-attestation")
	}

	if !ok {
		st = &state{
			lastSeq: event.SeqNo,
			seenJTI: map[string]struct{}{claims.ID: {}},
		}
		m.bySID[event.SessionID] = st
	} else {
		if _, replayed := st.seenJTI[claims.ID]; replayed {
			st.blocked = true
			return blockHard("token jti replay detected", "token-replay")
		}
		st.seenJTI[claims.ID] = struct{}{}
		if event.SeqNo != st.lastSeq+1 {
			st.blocked = true
			return blockHard(
				fmt.Sprintf("invalid seq_no: got %d expected %d", event.SeqNo, st.lastSeq+1),
				"seq-no-violation",
			)
		}
		st.lastSeq = event.SeqNo
	}

	if event.EventType == "session_start" {
		if st.capabilities != nil {
			st.blocked = true
			return blockHard("session_start cannot reset capability ceiling", "capability-reset")
		}
		cap, err := parseCapabilities(event.Action)
		if err != nil {
			st.blocked = true
			return blockHard(err.Error(), "invalid-capabilities")
		}
		st.capabilities = cap
		return allow("session-start")
	}

	decision := enforceCapabilityCeiling(st.capabilities, event)
	if decision != nil {
		return *decision
	}

	return allow("session-ok")
}

func (m *Manager) verifyToken(event *types.Event) (*Claims, error) {
	token, err := jwt.ParseWithClaims(event.AttestationToken, &Claims{}, func(token *jwt.Token) (any, error) {
		if token.Method.Alg() != jwt.SigningMethodEdDSA.Alg() {
			return nil, fmt.Errorf("unexpected signing method: %s", token.Method.Alg())
		}
		return m.pubKey, nil
	})
	if err != nil {
		return nil, err
	}
	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token claims")
	}
	if typ, _ := token.Header["typ"].(string); typ != expectedTokenTyp {
		return nil, fmt.Errorf("token typ mismatch: got %q want %q", typ, expectedTokenTyp)
	}
	if claims.Subject != event.AgentID {
		return nil, fmt.Errorf("token sub mismatch: got %s want %s", claims.Subject, event.AgentID)
	}
	if claims.SID != event.SessionID {
		return nil, fmt.Errorf("token sid mismatch: got %s want %s", claims.SID, event.SessionID)
	}
	if !containsClaim(claims.Audience, expectedAudience) {
		return nil, fmt.Errorf("token aud mismatch: expected %s", expectedAudience)
	}
	if claims.ID == "" {
		return nil, errors.New("token jti is required")
	}
	if claims.ExpiresAt == nil || claims.ExpiresAt.Time.Before(time.Now()) {
		return nil, errors.New("token is expired")
	}
	return claims, nil
}

func (m *Manager) block(sessionID string, seqNo int64) {
	st, ok := m.bySID[sessionID]
	if !ok {
		m.bySID[sessionID] = &state{lastSeq: seqNo, blocked: true}
		return
	}
	st.blocked = true
}

func allow(reason string) types.Decision {
	return types.Decision{Verdict: types.VerdictAllow, RuleID: "session", Reason: reason}
}

func blockHard(reason, ruleID string) types.Decision {
	return types.Decision{Verdict: types.VerdictBlockHard, RuleID: ruleID, Reason: reason}
}

func parseCapabilities(action map[string]any) (*capabilityCeiling, error) {
	rawCaps, ok := action["capabilities"]
	if !ok {
		return nil, errors.New("session_start missing action.capabilities")
	}
	capsMap, ok := rawCaps.(map[string]any)
	if !ok {
		return nil, errors.New("action.capabilities must be an object")
	}

	network, _ := capsMap["network"].(bool)
	fsWrite, _ := capsMap["fs_write"].(bool)
	fsScope, _ := capsMap["fs_scope"].(string)

	execAllow := make(map[string]struct{})
	if rawExecAllow, ok := capsMap["exec_allow"]; ok {
		switch items := rawExecAllow.(type) {
		case []any:
			for _, item := range items {
				s, ok := item.(string)
				if ok && s != "" {
					execAllow[s] = struct{}{}
				}
			}
		case []string:
			for _, s := range items {
				if s != "" {
					execAllow[s] = struct{}{}
				}
			}
		}
	}

	return &capabilityCeiling{
		Network:   network,
		FSWrite:   fsWrite,
		FSScope:   fsScope,
		ExecAllow: execAllow,
	}, nil
}

func enforceCapabilityCeiling(cap *capabilityCeiling, event *types.Event) *types.Decision {
	if cap == nil {
		return nil
	}

	switch event.EventType {
	case "net_connect", "net_dns":
		if !cap.Network {
			d := types.Decision{Verdict: types.VerdictDeny, RuleID: "cap-network-disabled", Reason: "network capability disabled"}
			return &d
		}
	case "file_write":
		if !cap.FSWrite {
			d := types.Decision{Verdict: types.VerdictDeny, RuleID: "cap-fs-write-disabled", Reason: "fs_write capability disabled"}
			return &d
		}
		path := stringField(event.Action, "path_canonical")
		if path == "" {
			path = stringField(event.Action, "path")
		}
		if cap.FSScope != "" && path != "" && !isPathWithinScope(path, cap.FSScope) {
			d := types.Decision{Verdict: types.VerdictDeny, RuleID: "cap-fs-scope", Reason: "path outside fs_scope"}
			return &d
		}
	case "exec":
		if len(cap.ExecAllow) == 0 {
			return nil
		}
		exe := stringField(event.Action, "exe")
		if _, ok := cap.ExecAllow[exe]; !ok {
			d := types.Decision{Verdict: types.VerdictDeny, RuleID: "cap-exec-not-allowed", Reason: "exe not in capability exec_allow"}
			return &d
		}
	}
	return nil
}

func stringField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func isPathWithinScope(path, scope string) bool {
	p := filepath.Clean(path)
	s := filepath.Clean(scope)
	if p == s {
		return true
	}
	return strings.HasPrefix(p, s+string(filepath.Separator))
}

func containsClaim(values jwt.ClaimStrings, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
