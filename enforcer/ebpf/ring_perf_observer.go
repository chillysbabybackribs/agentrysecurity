package ebpf

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"
)

type RingRecord struct {
	RawSample []byte
	Remaining uint64
}

type PerfRecord struct {
	RawSample   []byte
	LostSamples uint64
}

type RingReader interface {
	Read() (RingRecord, error)
	Close() error
}

type PerfReader interface {
	Read() (PerfRecord, error)
	Close() error
}

type KernelEventDecoder func(raw []byte) (KernelEvent, error)

type RingPerfObserver struct {
	sourceName     string
	healthInterval time.Duration
	losses         *LossCounter
	ringReader     RingReader
	perfReader     PerfReader
	decoder        KernelEventDecoder
}

func NewRingPerfObserver(sourceName string, ringReader RingReader, perfReader PerfReader, decoder KernelEventDecoder, healthInterval time.Duration) *RingPerfObserver {
	if sourceName == "" {
		sourceName = "ebpf/ringperf"
	}
	if decoder == nil {
		decoder = DecodeJSONKernelEvent
	}
	if healthInterval <= 0 {
		healthInterval = 2 * time.Second
	}
	return &RingPerfObserver{
		sourceName:     sourceName,
		healthInterval: healthInterval,
		losses:         &LossCounter{},
		ringReader:     ringReader,
		perfReader:     perfReader,
		decoder:        decoder,
	}
}

func (o *RingPerfObserver) Start(ctx context.Context) (<-chan KernelEvent, <-chan HealthEvent, error) {
	if o.ringReader == nil && o.perfReader == nil {
		return nil, nil, errors.New("ring/perf observer requires at least one reader")
	}

	kernelCh := make(chan KernelEvent, 32)
	healthCh := make(chan HealthEvent, 8)
	var wg sync.WaitGroup

	healthCh <- o.makeHealth("starting", "ring/perf observer initialized")

	if o.ringReader != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o.consumeRing(ctx, kernelCh, healthCh)
		}()
	}
	if o.perfReader != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o.consumePerf(ctx, kernelCh, healthCh)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		o.emitHealth(ctx, healthCh)
	}()
	go func() {
		wg.Wait()
		close(kernelCh)
		close(healthCh)
	}()

	return kernelCh, healthCh, nil
}

func (o *RingPerfObserver) consumeRing(ctx context.Context, kernelCh chan<- KernelEvent, healthCh chan<- HealthEvent) {
	defer func() { _ = o.ringReader.Close() }()
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		rec, err := o.ringReader.Read()
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
				return
			}
			healthCh <- o.makeHealth("degraded", "ring reader error")
			return
		}
		ev, err := o.decoder(rec.RawSample)
		if err != nil {
			healthCh <- o.makeHealth("degraded", "ring sample decode error")
			continue
		}
		if ev.Source == "" {
			ev.Source = o.sourceName
		}
		if ev.TimestampNS == 0 {
			ev.TimestampNS = time.Now().UnixNano()
		}
		kernelCh <- ev
	}
}

func (o *RingPerfObserver) consumePerf(ctx context.Context, kernelCh chan<- KernelEvent, healthCh chan<- HealthEvent) {
	defer func() { _ = o.perfReader.Close() }()
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		rec, err := o.perfReader.Read()
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
				return
			}
			healthCh <- o.makeHealth("degraded", "perf reader error")
			return
		}
		if rec.LostSamples > 0 {
			o.losses.AddPerfBufDropped(rec.LostSamples)
		}
		if len(rec.RawSample) == 0 {
			continue
		}
		ev, err := o.decoder(rec.RawSample)
		if err != nil {
			healthCh <- o.makeHealth("degraded", "perf sample decode error")
			continue
		}
		if ev.Source == "" {
			ev.Source = o.sourceName
		}
		if ev.TimestampNS == 0 {
			ev.TimestampNS = time.Now().UnixNano()
		}
		kernelCh <- ev
	}
}

func (o *RingPerfObserver) emitHealth(ctx context.Context, healthCh chan<- HealthEvent) {
	ticker := time.NewTicker(o.healthInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			healthCh <- o.makeHealth("stopped", "ring/perf observer stopped")
			return
		case <-ticker.C:
			ringLoss, perfLoss := o.losses.Snapshot()
			status := "ok"
			msg := "observer heartbeat"
			if ringLoss > 0 || perfLoss > 0 {
				status = "degraded"
				msg = "kernel event loss detected"
			}
			healthCh <- o.makeHealth(status, msg)
		}
	}
}

func (o *RingPerfObserver) makeHealth(status, msg string) HealthEvent {
	ringLoss, perfLoss := o.losses.Snapshot()
	return HealthEvent{
		TimestampNS: time.Now().UnixNano(),
		Source:      o.sourceName,
		Status:      status,
		Message:     msg,
		LossRingBuf: ringLoss,
		LossPerfBuf: perfLoss,
		Details: map[string]any{
			"observer_mode": "ringperf",
		},
	}
}

func DecodeJSONKernelEvent(raw []byte) (KernelEvent, error) {
	var ev KernelEvent
	if err := json.Unmarshal(raw, &ev); err == nil {
		return ev, nil
	}
	// Fallback for raw C struct emitted by observer.bpf.c:
	// struct kernel_event {
	//   __u64 timestamp_ns;
	//   __u32 kind, pid, tid, uid, gid;
	//   char  comm[16];
	// }
	if len(raw) < 44 {
		return KernelEvent{}, errors.New("kernel event decode failed: not json and raw sample too short")
	}
	ts := int64(binary.LittleEndian.Uint64(raw[0:8]))
	kindNum := binary.LittleEndian.Uint32(raw[8:12])
	pid := int32(binary.LittleEndian.Uint32(raw[12:16]))
	tid := int32(binary.LittleEndian.Uint32(raw[16:20]))
	uid := binary.LittleEndian.Uint32(raw[20:24])
	gid := binary.LittleEndian.Uint32(raw[24:28])
	commRaw := raw[28:44]

	commEnd := 0
	for commEnd < len(commRaw) && commRaw[commEnd] != 0 {
		commEnd++
	}
	kind := mapKind(kindNum)
	if kind == "" {
		kind = "unknown"
	}

	return KernelEvent{
		TimestampNS: ts,
		Kind:        kind,
		PID:         pid,
		TID:         tid,
		UID:         uid,
		GID:         gid,
		Comm:        string(commRaw[:commEnd]),
	}, nil
}

func mapKind(kind uint32) string {
	switch kind {
	case 1:
		return "execve"
	case 2:
		return "openat"
	case 3:
		return "connect"
	default:
		return ""
	}
}
