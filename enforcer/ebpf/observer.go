package ebpf

import (
	"context"
	"sync/atomic"
	"time"
)

type KernelEvent struct {
	TimestampNS int64          `json:"timestamp_ns"`
	Source      string         `json:"source"`
	Kind        string         `json:"kind"`
	PID         int32          `json:"pid"`
	TID         int32          `json:"tid"`
	UID         uint32         `json:"uid"`
	GID         uint32         `json:"gid"`
	Comm        string         `json:"comm"`
	Action      map[string]any `json:"action,omitempty"`
}

type HealthEvent struct {
	TimestampNS int64          `json:"timestamp_ns"`
	Source      string         `json:"source"`
	Status      string         `json:"status"`
	Message     string         `json:"message"`
	LossRingBuf uint64         `json:"loss_ringbuf"`
	LossPerfBuf uint64         `json:"loss_perfbuf"`
	Details     map[string]any `json:"details,omitempty"`
}

func (h HealthEvent) ActionPayload() map[string]any {
	payload := map[string]any{
		"source":       h.Source,
		"status":       h.Status,
		"message":      h.Message,
		"loss_ringbuf": h.LossRingBuf,
		"loss_perfbuf": h.LossPerfBuf,
	}
	for k, v := range h.Details {
		payload[k] = v
	}
	return payload
}

type Observer interface {
	Start(ctx context.Context) (<-chan KernelEvent, <-chan HealthEvent, error)
}

type LossCounter struct {
	ringBufDropped atomic.Uint64
	perfBufDropped atomic.Uint64
}

func (l *LossCounter) AddRingBufDropped(n uint64) {
	l.ringBufDropped.Add(n)
}

func (l *LossCounter) AddPerfBufDropped(n uint64) {
	l.perfBufDropped.Add(n)
}

func (l *LossCounter) Snapshot() (ring uint64, perf uint64) {
	return l.ringBufDropped.Load(), l.perfBufDropped.Load()
}

type NoopObserver struct {
	healthInterval time.Duration
	losses         *LossCounter
}

func NewNoopObserver(healthInterval time.Duration) *NoopObserver {
	if healthInterval <= 0 {
		healthInterval = 5 * time.Second
	}
	return &NoopObserver{
		healthInterval: healthInterval,
		losses:         &LossCounter{},
	}
}

func (o *NoopObserver) Start(ctx context.Context) (<-chan KernelEvent, <-chan HealthEvent, error) {
	kernelCh := make(chan KernelEvent)
	healthCh := make(chan HealthEvent, 4)

	go func() {
		defer close(kernelCh)
		<-ctx.Done()
	}()
	go func() {
		defer close(healthCh)
		healthCh <- o.makeHealth("starting", "observer initialized")

		ticker := time.NewTicker(o.healthInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				healthCh <- o.makeHealth("stopped", "observer stopped")
				return
			case <-ticker.C:
				healthCh <- o.makeHealth("ok", "observer heartbeat")
			}
		}
	}()

	return kernelCh, healthCh, nil
}

func (o *NoopObserver) makeHealth(status, msg string) HealthEvent {
	ringLoss, perfLoss := o.losses.Snapshot()
	return HealthEvent{
		TimestampNS: time.Now().UnixNano(),
		Source:      "ebpf/noop",
		Status:      status,
		Message:     msg,
		LossRingBuf: ringLoss,
		LossPerfBuf: perfLoss,
		Details: map[string]any{
			"observer_mode": "noop",
		},
	}
}
