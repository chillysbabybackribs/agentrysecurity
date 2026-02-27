package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentedr/enforcer/policy"
)

func TestValidateStartupConfig_RejectsInvalidValues(t *testing.T) {
	engine := mustLoadPolicy(t, "../policies/exec-allowlist-v1.yaml")
	base := startupConfig{
		SocketPath:       "/tmp/agent-edr.sock",
		PolicyPath:       "../policies/exec-allowlist-v1.yaml",
		EventsDB:         "./events.db",
		EvalTimeout:      5 * time.Millisecond,
		SecureMode:       true,
		RequireEBPFCheck: false,
		EnableObserver:   false,
		ObserverMode:     "noop",
		PerfBufferBytes:  4096,
	}

	tests := []struct {
		name string
		cfg  startupConfig
	}{
		{name: "empty socket", cfg: with(base, func(c *startupConfig) { c.SocketPath = "" })},
		{name: "relative socket", cfg: with(base, func(c *startupConfig) { c.SocketPath = "agent-edr.sock" })},
		{name: "empty policy", cfg: with(base, func(c *startupConfig) { c.PolicyPath = "" })},
		{name: "empty events db", cfg: with(base, func(c *startupConfig) { c.EventsDB = "" })},
		{name: "zero timeout", cfg: with(base, func(c *startupConfig) { c.EvalTimeout = 0 })},
		{name: "huge timeout", cfg: with(base, func(c *startupConfig) { c.EvalTimeout = 101 * time.Millisecond })},
		{name: "socket path too long", cfg: with(base, func(c *startupConfig) {
			c.SocketPath = "/tmp/" + strings.Repeat("a", 200) + ".sock"
		})},
		{name: "observer invalid mode", cfg: with(base, func(c *startupConfig) {
			c.EnableObserver = true
			c.ObserverMode = "badmode"
		})},
		{name: "ringperf without maps", cfg: with(base, func(c *startupConfig) {
			c.EnableObserver = true
			c.ObserverMode = "ringperf"
		})},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateStartupConfig(tt.cfg, engine); err == nil {
				t.Fatalf("expected validation error for %s", tt.name)
			}
		})
	}
}

func TestValidateStartupConfig_RejectsWorldWritableNonStickyParent(t *testing.T) {
	engine := mustLoadPolicy(t, "../policies/exec-allowlist-v1.yaml")
	parent := filepath.Join(t.TempDir(), "unsafe")
	if err := os.MkdirAll(parent, 0o777); err != nil {
		t.Fatalf("mkdir unsafe parent: %v", err)
	}
	if err := os.Chmod(parent, 0o777); err != nil {
		t.Fatalf("chmod unsafe parent: %v", err)
	}
	cfg := startupConfig{
		SocketPath:       filepath.Join(parent, "agent-edr.sock"),
		PolicyPath:       "../policies/exec-allowlist-v1.yaml",
		EventsDB:         "./events.db",
		EvalTimeout:      5 * time.Millisecond,
		SecureMode:       true,
		RequireEBPFCheck: false,
		EnableObserver:   false,
	}
	if err := validateStartupConfig(cfg, engine); err == nil {
		t.Fatal("expected validation error for world-writable non-sticky parent")
	}
}

func TestValidateStartupConfig_AllowsTmpStickyParent(t *testing.T) {
	engine := mustLoadPolicy(t, "../policies/exec-allowlist-v1.yaml")
	cfg := startupConfig{
		SocketPath:       "/tmp/agent-edr-test.sock",
		PolicyPath:       "../policies/exec-allowlist-v1.yaml",
		EventsDB:         "./events.db",
		EvalTimeout:      5 * time.Millisecond,
		SecureMode:       true,
		RequireEBPFCheck: false,
		EnableObserver:   false,
	}
	if err := validateStartupConfig(cfg, engine); err != nil {
		t.Fatalf("expected /tmp sticky parent to be allowed, got: %v", err)
	}
}

func TestValidateStartupConfig_RejectsNonDenyDefaultInSecureMode(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.yaml")
	err := os.WriteFile(p, []byte(`policy:
  id: insecure
  version: 1.0.0
  default_verdict: ALLOW
  rules: []
`), 0644)
	if err != nil {
		t.Fatalf("write temp policy: %v", err)
	}
	engine, err := policy.LoadFile(p)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}

	cfg := startupConfig{
		SocketPath:       "/tmp/agent-edr.sock",
		PolicyPath:       p,
		EventsDB:         "./events.db",
		EvalTimeout:      5 * time.Millisecond,
		SecureMode:       true,
		RequireEBPFCheck: false,
		EnableObserver:   false,
	}
	if err := validateStartupConfig(cfg, engine); err == nil {
		t.Fatal("expected secure mode validation failure for default_verdict=ALLOW")
	}
}

func TestReadSecureMode_DefaultsTrue(t *testing.T) {
	t.Setenv("AGENT_EDR_SECURE_MODE", "")
	if !readSecureMode() {
		t.Fatal("expected secure mode default true")
	}
}

func TestReadSecureMode_Parse(t *testing.T) {
	t.Setenv("AGENT_EDR_SECURE_MODE", "false")
	if readSecureMode() {
		t.Fatal("expected secure mode false when env is false")
	}

	t.Setenv("AGENT_EDR_SECURE_MODE", "invalid")
	if !readSecureMode() {
		t.Fatal("expected secure mode true on parse failure")
	}
}

func TestReadRequireEBPF_DefaultFalse(t *testing.T) {
	t.Setenv("AGENT_EDR_REQUIRE_EBPF", "")
	if readRequireEBPF() {
		t.Fatal("expected require-ebpf default false")
	}
}

func TestReadRequireEBPF_Parse(t *testing.T) {
	t.Setenv("AGENT_EDR_REQUIRE_EBPF", "true")
	if !readRequireEBPF() {
		t.Fatal("expected require-ebpf true when env is true")
	}
	t.Setenv("AGENT_EDR_REQUIRE_EBPF", "invalid")
	if readRequireEBPF() {
		t.Fatal("expected require-ebpf false on parse failure")
	}
}

func TestReadEnableObserver_DefaultFalse(t *testing.T) {
	t.Setenv("AGENT_EDR_ENABLE_EBPF_OBSERVER", "")
	if readEnableObserver() {
		t.Fatal("expected observer disabled by default")
	}
}

func TestReadEnableObserver_Parse(t *testing.T) {
	t.Setenv("AGENT_EDR_ENABLE_EBPF_OBSERVER", "true")
	if !readEnableObserver() {
		t.Fatal("expected observer enabled when env is true")
	}
	t.Setenv("AGENT_EDR_ENABLE_EBPF_OBSERVER", "invalid")
	if readEnableObserver() {
		t.Fatal("expected observer false on parse failure")
	}
}

func TestReadObserverMode_DefaultNoop(t *testing.T) {
	t.Setenv("AGENT_EDR_EBPF_OBSERVER_MODE", "")
	if got := readObserverMode(); got != "noop" {
		t.Fatalf("expected noop default, got %s", got)
	}
}

func TestReadObserverMode_Parse(t *testing.T) {
	t.Setenv("AGENT_EDR_EBPF_OBSERVER_MODE", "RINGPERF")
	if got := readObserverMode(); got != "ringperf" {
		t.Fatalf("expected ringperf, got %s", got)
	}
}

func TestReadPerfBufferBytes_DefaultAndParse(t *testing.T) {
	t.Setenv("AGENT_EDR_EBPF_PERF_BUFFER_BYTES", "")
	if got := readPerfBufferBytes(); got != 4096 {
		t.Fatalf("expected default 4096, got %d", got)
	}
	t.Setenv("AGENT_EDR_EBPF_PERF_BUFFER_BYTES", "8192")
	if got := readPerfBufferBytes(); got != 8192 {
		t.Fatalf("expected 8192, got %d", got)
	}
	t.Setenv("AGENT_EDR_EBPF_PERF_BUFFER_BYTES", "bad")
	if got := readPerfBufferBytes(); got != 4096 {
		t.Fatalf("expected fallback 4096, got %d", got)
	}
}

func TestBuildObserverFromConfig_Noop(t *testing.T) {
	cfg := startupConfig{
		ObserverMode:    "noop",
		PerfBufferBytes: 4096,
	}
	obs, err := buildObserverFromConfig(cfg)
	if err != nil {
		t.Fatalf("expected noop observer build success, got %v", err)
	}
	if obs == nil {
		t.Fatal("expected non-nil observer")
	}
}

func mustLoadPolicy(t *testing.T, path string) *policy.Engine {
	t.Helper()
	engine, err := policy.LoadFile(path)
	if err != nil {
		t.Fatalf("load policy %s: %v", path, err)
	}
	return engine
}

func with(base startupConfig, mut func(*startupConfig)) startupConfig {
	c := base
	mut(&c)
	return c
}
