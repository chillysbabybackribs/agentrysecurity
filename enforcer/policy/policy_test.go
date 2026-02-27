package policy

import (
	"os"
	"path/filepath"
	"testing"

	"agentedr/enforcer/types"
)

func TestEvaluate_AllowRule(t *testing.T) {
	engine, err := LoadFile("../../policies/exec-allowlist-v1.yaml")
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}

	event := &types.Event{
		EventType: "exec",
		Action: map[string]any{
			"exe":  "/usr/bin/python3",
			"argv": []any{"python3", "main.py"},
		},
	}

	decision := engine.Evaluate(event)
	if decision.Verdict != types.VerdictAllow {
		t.Fatalf("expected ALLOW, got %s", decision.Verdict)
	}
	if decision.RuleID != "allow-python3" {
		t.Fatalf("expected allow-python3, got %s", decision.RuleID)
	}
}

func TestEvaluate_DefaultDeny(t *testing.T) {
	engine, err := LoadFile("../../policies/exec-allowlist-v1.yaml")
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}

	event := &types.Event{
		EventType: "exec",
		Action: map[string]any{
			"exe":  "/usr/bin/wget",
			"argv": []any{"wget", "https://example.com"},
		},
	}

	decision := engine.Evaluate(event)
	if decision.Verdict != types.VerdictDeny {
		t.Fatalf("expected DENY, got %s", decision.Verdict)
	}
	if decision.RuleID != "default" {
		t.Fatalf("expected default rule, got %s", decision.RuleID)
	}
}

func TestInv09_PolicyHashMismatchRefusesLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(p, []byte("policy:\n  id: p\n  version: 1.0.0\n  default_verdict: DENY\n  rules: []\n"), 0644); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	if _, err := LoadFileWithExpectedHash(p, "deadbeef"); err == nil {
		t.Fatal("expected hash mismatch error, got nil")
	}
}

func TestFileWriteOutsideWorkspaceIsDenied(t *testing.T) {
	engine, err := LoadFile("../../policies/exec-allowlist-v1.yaml")
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}

	outside := &types.Event{
		EventType: "file_write",
		Action: map[string]any{
			"in_workspace": false,
			"path":         "/tmp/exfil.txt",
		},
	}
	decision := engine.Evaluate(outside)
	if decision.Verdict != types.VerdictDeny {
		t.Fatalf("expected DENY for outside workspace write, got %s", decision.Verdict)
	}
	if decision.RuleID != "deny-file-write-outside-workspace" {
		t.Fatalf("expected deny-file-write-outside-workspace, got %s", decision.RuleID)
	}

	inside := &types.Event{
		EventType: "file_write",
		Action: map[string]any{
			"in_workspace": true,
			"path":         "/workspace/project/out.txt",
		},
	}
	decision = engine.Evaluate(inside)
	if decision.Verdict != types.VerdictAllow {
		t.Fatalf("expected ALLOW for in-workspace write, got %s", decision.Verdict)
	}
}
