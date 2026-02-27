package ebpf

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"testing"
	"time"
)

type scriptedRingReader struct {
	records []RingRecord
	idx     int
}

func (r *scriptedRingReader) Read() (RingRecord, error) {
	if r.idx >= len(r.records) {
		return RingRecord{}, io.EOF
	}
	rec := r.records[r.idx]
	r.idx++
	return rec, nil
}

func (r *scriptedRingReader) Close() error { return nil }

type scriptedPerfReader struct {
	records []PerfRecord
	idx     int
}

func (r *scriptedPerfReader) Read() (PerfRecord, error) {
	if r.idx >= len(r.records) {
		return PerfRecord{}, io.EOF
	}
	rec := r.records[r.idx]
	r.idx++
	return rec, nil
}

func (r *scriptedPerfReader) Close() error { return nil }

func TestRingPerfObserver_EmitsKernelEventsAndLossHealth(t *testing.T) {
	k1 := mustJSON(t, KernelEvent{Kind: "execve", PID: 1234})
	k2 := mustJSON(t, KernelEvent{Kind: "openat", PID: 1234})
	ring := &scriptedRingReader{
		records: []RingRecord{
			{RawSample: k1},
		},
	}
	perf := &scriptedPerfReader{
		records: []PerfRecord{
			{LostSamples: 2},
			{RawSample: k2, LostSamples: 1},
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	obs := NewRingPerfObserver("ebpf/test", ring, perf, DecodeJSONKernelEvent, 10*time.Millisecond)
	kernelCh, healthCh, err := obs.Start(ctx)
	if err != nil {
		t.Fatalf("start observer: %v", err)
	}

	receivedKinds := map[string]bool{}
	timeout := time.After(500 * time.Millisecond)
	for len(receivedKinds) < 2 {
		select {
		case ev := <-kernelCh:
			receivedKinds[ev.Kind] = true
		case <-timeout:
			t.Fatal("timed out waiting for kernel events")
		}
	}

	foundDegraded := false
	timeout = time.After(500 * time.Millisecond)
	for !foundDegraded {
		select {
		case h := <-healthCh:
			if h.Status == "degraded" && h.LossPerfBuf >= 3 {
				foundDegraded = true
			}
		case <-timeout:
			t.Fatal("timed out waiting for degraded health event")
		}
	}
}

func TestRingPerfObserver_RequiresAtLeastOneReader(t *testing.T) {
	obs := NewRingPerfObserver("ebpf/test", nil, nil, nil, 10*time.Millisecond)
	_, _, err := obs.Start(context.Background())
	if err == nil {
		t.Fatal("expected error when no readers configured")
	}
}

func TestDecodeJSONKernelEvent_FallbackBinaryStruct(t *testing.T) {
	raw := make([]byte, 44)
	binary.LittleEndian.PutUint64(raw[0:8], uint64(123456789))
	binary.LittleEndian.PutUint32(raw[8:12], 2) // openat
	binary.LittleEndian.PutUint32(raw[12:16], uint32(4321))
	binary.LittleEndian.PutUint32(raw[16:20], uint32(4322))
	binary.LittleEndian.PutUint32(raw[20:24], uint32(1000))
	binary.LittleEndian.PutUint32(raw[24:28], uint32(1000))
	copy(raw[28:44], []byte("python3"))

	ev, err := DecodeJSONKernelEvent(raw)
	if err != nil {
		t.Fatalf("decode fallback binary: %v", err)
	}
	if ev.Kind != "openat" {
		t.Fatalf("expected kind=openat, got %s", ev.Kind)
	}
	if ev.PID != 4321 || ev.TID != 4322 {
		t.Fatalf("unexpected pid/tid: %d/%d", ev.PID, ev.TID)
	}
	if ev.Comm != "python3" {
		t.Fatalf("expected comm=python3, got %q", ev.Comm)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	return b
}
