package ebpf

import (
	"testing"
	"time"

	"agentedr/enforcer/types"
)

func TestCorrelator_MatchedKernelEventNoAlert(t *testing.T) {
	c := NewCorrelator(2 * time.Second)
	c.ObserveSDK(&types.Event{
		EventType:        "exec",
		TimestampNS:      time.Now().UnixNano(),
		AttestationToken: "token",
		Action: map[string]any{
			"pid": int64(1234),
		},
	}, types.Decision{Verdict: types.VerdictAllow})

	alert := c.ObserveKernel(KernelEvent{
		Kind:        "execve",
		PID:         1234,
		TimestampNS: time.Now().UnixNano(),
	})
	if alert != nil {
		t.Fatalf("expected nil alert for matched event, got %+v", alert)
	}
}

func TestCorrelator_UnmatchedKernelEventAlerts(t *testing.T) {
	c := NewCorrelatorWithConfig(CorrelatorConfig{
		Window:          2 * time.Second,
		AllowlistedPIDs: []int64{4321},
	})
	alert := c.ObserveKernel(KernelEvent{
		Kind:        "connect",
		PID:         4321,
		TimestampNS: time.Now().UnixNano(),
		Comm:        "python3",
	})
	if alert == nil {
		t.Fatal("expected alert for unmatched kernel event")
	}
	if alert.EventType != "security_unattested_process" {
		t.Fatalf("unexpected alert type: %s", alert.EventType)
	}
}

func TestCorrelator_ExpiredWindowAlerts(t *testing.T) {
	c := NewCorrelator(10 * time.Millisecond)
	oldTS := time.Now().Add(-1 * time.Second).UnixNano()
	c.ObserveSDK(&types.Event{
		EventType:        "exec",
		TimestampNS:      oldTS,
		AttestationToken: "token",
		Action: map[string]any{
			"pid": int64(1234),
		},
	}, types.Decision{Verdict: types.VerdictAllow})

	alert := c.ObserveKernel(KernelEvent{
		Kind:        "execve",
		PID:         1234,
		TimestampNS: time.Now().UnixNano(),
	})
	if alert == nil {
		t.Fatal("expected alert after correlation window expiry")
	}
}

func TestCorrelator_UnmonitoredPIDNoAlert(t *testing.T) {
	c := NewCorrelator(2 * time.Second)
	alert := c.ObserveKernel(KernelEvent{
		Kind:        "openat",
		PID:         5555,
		TimestampNS: time.Now().UnixNano(),
	})
	if alert != nil {
		t.Fatalf("expected no alert for unmonitored pid, got %+v", alert)
	}
}

func TestCorrelator_CooldownDedup(t *testing.T) {
	c := NewCorrelatorWithConfig(CorrelatorConfig{
		Window:          2 * time.Second,
		AlertCooldown:   10 * time.Second,
		AllowlistedPIDs: []int64{9999},
	})
	now := time.Now().UnixNano()
	first := c.ObserveKernel(KernelEvent{Kind: "openat", PID: 9999, TimestampNS: now})
	if first == nil {
		t.Fatal("expected first alert")
	}
	second := c.ObserveKernel(KernelEvent{Kind: "openat", PID: 9999, TimestampNS: now + int64(time.Second)})
	if second != nil {
		t.Fatalf("expected second alert to be deduped, got %+v", second)
	}
}

func TestParsePIDAllowlist(t *testing.T) {
	got := ParsePIDAllowlist("123, abc, 456, -1,  789")
	if len(got) != 3 || got[0] != 123 || got[1] != 456 || got[2] != 789 {
		t.Fatalf("unexpected allowlist parse: %+v", got)
	}
}
