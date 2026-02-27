package ebpf

import (
	"context"
	"testing"
	"time"
)

func TestNoopObserverEmitsHealthWithLossCounters(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	obs := NewNoopObserver(10 * time.Millisecond)
	_, healthCh, err := obs.Start(ctx)
	if err != nil {
		t.Fatalf("start observer: %v", err)
	}

	select {
	case h := <-healthCh:
		if h.Source != "ebpf/noop" {
			t.Fatalf("unexpected source: %s", h.Source)
		}
		if h.Status == "" {
			t.Fatal("health status must not be empty")
		}
		if h.LossRingBuf != 0 || h.LossPerfBuf != 0 {
			t.Fatalf("expected zero loss counters, got ring=%d perf=%d", h.LossRingBuf, h.LossPerfBuf)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("timed out waiting for health event")
	}
}
