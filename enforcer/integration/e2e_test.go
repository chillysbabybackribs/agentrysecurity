package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"agentedr/enforcer/events"
	"agentedr/enforcer/ipc"
	"agentedr/enforcer/policy"
	"agentedr/enforcer/session"
	"agentedr/enforcer/types"
	"github.com/golang-jwt/jwt/v5"
)

func TestPhase0_E2E_PythonSDKToEnforcer(t *testing.T) {
	repoRoot := repoRootFromThisFile(t)
	sdkPath := filepath.Join(repoRoot, "sdk", "python")
	policyPath := filepath.Join(repoRoot, "policies", "exec-allowlist-v1.yaml")
	tmpDir := t.TempDir()
	socketPath := shortSocketPath(t)
	dbPath := filepath.Join(tmpDir, "events.db")

	engine, err := policy.LoadFile(policyPath)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sessions := session.NewManager(pub)
	store, err := events.NewSQLite(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	srv := ipc.NewServer(socketPath, 100*time.Millisecond, engine, sessions, store, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- srv.Serve(ctx)
	}()
	waitForSocket(t, socketPath, serverErr)

	allowDecision := callPythonAuthorize(t, sdkPath, socketPath, types.Event{
		SchemaVersion:    "1.0",
		EventID:          "e-allow",
		EventType:        "exec",
		TimestampNS:      time.Now().UnixNano(),
		AgentID:          "agent-1",
		SessionID:        "session-1",
		SeqNo:            1,
		Nonce:            "n-1",
		AttestationToken: mustSignToken(t, priv, "agent-1", "session-1", "jti-a1-s1-1"),
		Action: map[string]any{
			"exe":  "/usr/bin/python3",
			"argv": []any{"python3", "main.py"},
		},
	})
	if allowDecision.Verdict != string(types.VerdictAllow) {
		t.Fatalf("expected ALLOW, got %s (%s)", allowDecision.Verdict, allowDecision.Reason)
	}

	denyDecision := callPythonAuthorize(t, sdkPath, socketPath, types.Event{
		SchemaVersion:    "1.0",
		EventID:          "e-deny",
		EventType:        "exec",
		TimestampNS:      time.Now().UnixNano(),
		AgentID:          "agent-1",
		SessionID:        "session-1",
		SeqNo:            2,
		Nonce:            "n-2",
		AttestationToken: mustSignToken(t, priv, "agent-1", "session-1", "jti-a1-s1-2"),
		Action: map[string]any{
			"exe":  "/usr/bin/wget",
			"argv": []any{"wget", "https://example.com"},
		},
	})
	if denyDecision.Verdict != string(types.VerdictDeny) {
		t.Fatalf("expected DENY, got %s (%s)", denyDecision.Verdict, denyDecision.Reason)
	}

	writeOutsideDecision := callPythonAuthorize(t, sdkPath, socketPath, types.Event{
		SchemaVersion:    "1.0",
		EventID:          "e-write-outside",
		EventType:        "file_write",
		TimestampNS:      time.Now().UnixNano(),
		AgentID:          "agent-1",
		SessionID:        "session-1",
		SeqNo:            3,
		Nonce:            "n-3",
		AttestationToken: mustSignToken(t, priv, "agent-1", "session-1", "jti-a1-s1-3"),
		Action: map[string]any{
			"path":          "/tmp/exfil.txt",
			"in_workspace":  false,
			"bytes_written": 128,
		},
	})
	if writeOutsideDecision.Verdict != string(types.VerdictDeny) {
		t.Fatalf("expected DENY for out-of-workspace write, got %s (%s)", writeOutsideDecision.Verdict, writeOutsideDecision.Reason)
	}

	startDecision := callPythonAuthorize(t, sdkPath, socketPath, types.Event{
		SchemaVersion:    "1.0",
		EventID:          "e-session-start",
		EventType:        "session_start",
		TimestampNS:      time.Now().UnixNano(),
		AgentID:          "agent-3",
		SessionID:        "session-3",
		SeqNo:            1,
		Nonce:            "n-4",
		AttestationToken: mustSignToken(t, priv, "agent-3", "session-3", "jti-a3-s3-1"),
		Action: map[string]any{
			"capabilities": map[string]any{
				"network":  false,
				"fs_write": true,
				"fs_scope": "/workspace/project",
			},
		},
	})
	if startDecision.Verdict != string(types.VerdictAllow) {
		t.Fatalf("expected ALLOW for session_start, got %s (%s)", startDecision.Verdict, startDecision.Reason)
	}

	netDenied := callPythonAuthorize(t, sdkPath, socketPath, types.Event{
		SchemaVersion:    "1.0",
		EventID:          "e-net-deny",
		EventType:        "net_connect",
		TimestampNS:      time.Now().UnixNano(),
		AgentID:          "agent-3",
		SessionID:        "session-3",
		SeqNo:            2,
		Nonce:            "n-5",
		AttestationToken: mustSignToken(t, priv, "agent-3", "session-3", "jti-a3-s3-2"),
		Action: map[string]any{
			"dst_host": "example.com",
			"dst_port": 443,
		},
	})
	if netDenied.Verdict != string(types.VerdictDeny) {
		t.Fatalf("expected DENY for disabled network capability, got %s (%s)", netDenied.Verdict, netDenied.Reason)
	}

	startExecCeiling := callPythonAuthorize(t, sdkPath, socketPath, types.Event{
		SchemaVersion:    "1.0",
		EventID:          "e-session-start-exec",
		EventType:        "session_start",
		TimestampNS:      time.Now().UnixNano(),
		AgentID:          "agent-4",
		SessionID:        "session-4",
		SeqNo:            1,
		Nonce:            "n-6",
		AttestationToken: mustSignToken(t, priv, "agent-4", "session-4", "jti-a4-s4-1"),
		Action: map[string]any{
			"capabilities": map[string]any{
				"network":    true,
				"fs_write":   true,
				"fs_scope":   "/workspace/project",
				"exec_allow": []any{"/usr/bin/python3"},
			},
		},
	})
	if startExecCeiling.Verdict != string(types.VerdictAllow) {
		t.Fatalf("expected ALLOW for session_start with exec ceiling, got %s (%s)", startExecCeiling.Verdict, startExecCeiling.Reason)
	}

	execCapDenied := callPythonAuthorize(t, sdkPath, socketPath, types.Event{
		SchemaVersion:    "1.0",
		EventID:          "e-exec-cap-deny",
		EventType:        "exec",
		TimestampNS:      time.Now().UnixNano(),
		AgentID:          "agent-4",
		SessionID:        "session-4",
		SeqNo:            2,
		Nonce:            "n-7",
		AttestationToken: mustSignToken(t, priv, "agent-4", "session-4", "jti-a4-s4-2"),
		Action: map[string]any{
			"exe":  "/usr/bin/git",
			"argv": []any{"git", "status"},
		},
	})
	if execCapDenied.Verdict != string(types.VerdictDeny) {
		t.Fatalf("expected DENY for exec outside capability allowlist, got %s (%s)", execCapDenied.Verdict, execCapDenied.Reason)
	}
	if execCapDenied.RuleID != "cap-exec-not-allowed" {
		t.Fatalf("expected cap-exec-not-allowed rule, got %s", execCapDenied.RuleID)
	}

	blockDecision := callPythonAuthorize(t, sdkPath, socketPath, types.Event{
		SchemaVersion: "1.0",
		EventID:       "e-block",
		EventType:     "exec",
		TimestampNS:   time.Now().UnixNano(),
		AgentID:       "agent-2",
		SessionID:     "session-2",
		SeqNo:         1,
		Nonce:         "n-8",
		Action: map[string]any{
			"exe":  "/usr/bin/python3",
			"argv": []any{"python3", "main.py"},
		},
	})
	if blockDecision.Verdict != string(types.VerdictBlockHard) {
		t.Fatalf("expected BLOCK_HARD, got %s (%s)", blockDecision.Verdict, blockDecision.Reason)
	}

	assertPersistedDecision(t, store, "e-allow", types.VerdictAllow, "allow-python3")
	assertPersistedDecision(t, store, "e-deny", types.VerdictDeny, "default")
	assertPersistedDecision(t, store, "e-write-outside", types.VerdictDeny, "deny-file-write-outside-workspace")
	assertPersistedDecision(t, store, "e-net-deny", types.VerdictDeny, "cap-network-disabled")
	assertPersistedDecision(t, store, "e-exec-cap-deny", types.VerdictDeny, "cap-exec-not-allowed")
	assertPersistedDecision(t, store, "e-block", types.VerdictBlockHard, "missing-attestation")

	cancel()
	select {
	case err := <-serverErr:
		if err != nil {
			t.Fatalf("server error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not shut down")
	}
}

type pyDecision struct {
	Verdict     string `json:"verdict"`
	RuleID      string `json:"rule_id"`
	RuleVersion string `json:"rule_version"`
	Reason      string `json:"reason"`
}

func callPythonAuthorize(t *testing.T, sdkPath, socketPath string, ev types.Event) pyDecision {
	t.Helper()
	eventJSON, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}

	script := strings.Join([]string{
		"import json, os, sys",
		"sys.path.insert(0, os.environ['SDK_PATH'])",
		"from agent_edr import EnforcerClient",
		"event = json.loads(os.environ['EVENT_JSON'])",
		"decision = EnforcerClient(socket_path=os.environ['SOCKET_PATH']).authorize(event)",
		"print(json.dumps(decision.__dict__))",
	}, "; ")
	cmd := exec.Command("python3", "-c", script)
	cmd.Env = append(os.Environ(),
		"SDK_PATH="+sdkPath,
		"SOCKET_PATH="+socketPath,
		"EVENT_JSON="+string(eventJSON),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python authorize failed: %v\noutput: %s", err, string(out))
	}

	var decision pyDecision
	if err := json.Unmarshal(out, &decision); err != nil {
		t.Fatalf("decode python decision: %v\nraw: %s", err, string(out))
	}
	return decision
}

func waitForSocket(t *testing.T, socketPath string, serverErr <-chan error) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-serverErr:
			if isSocketPermissionError(err) {
				t.Skipf("environment blocks unix socket listen; skipping e2e socket test: %v", err)
			}
			t.Fatalf("server exited before socket ready: %v", err)
		default:
		}
		if _, err := os.Stat(socketPath); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("socket did not appear: %s", socketPath)
}

func isSocketPermissionError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "operation not permitted") ||
		strings.Contains(msg, "permission denied") ||
		errors.Is(err, os.ErrPermission)
}

func shortSocketPath(t *testing.T) string {
	t.Helper()
	p, err := os.CreateTemp("/tmp", "edr-*.sock")
	if err != nil {
		t.Fatalf("create temp socket path: %v", err)
	}
	name := p.Name()
	_ = p.Close()
	_ = os.Remove(name)
	return name
}

func mustSignToken(t *testing.T, priv ed25519.PrivateKey, sub, sid, jti string) string {
	t.Helper()
	claims := session.Claims{
		SID: sid,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   sub,
			Audience:  jwt.ClaimStrings{"agentedr-enforcer"},
			ID:        jti,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["typ"] = "at+jwt"
	signed, err := token.SignedString(priv)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

func assertPersistedDecision(t *testing.T, store *events.Store, eventID string, wantVerdict types.Verdict, wantRuleID string) {
	t.Helper()
	got, err := store.DecisionByEventID(eventID)
	if err != nil {
		t.Fatalf("fetch persisted decision for %s: %v", eventID, err)
	}
	if got.Verdict != wantVerdict {
		t.Fatalf("persisted decision verdict mismatch for %s: got %s want %s", eventID, got.Verdict, wantVerdict)
	}
	if got.RuleID != wantRuleID {
		t.Fatalf("persisted decision rule mismatch for %s: got %s want %s", eventID, got.RuleID, wantRuleID)
	}
}

func repoRootFromThisFile(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot get caller")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}
