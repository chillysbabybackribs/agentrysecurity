package ebpf

import (
	"fmt"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/ringbuf"
)

type linuxRingReader struct {
	m      *ciliumebpf.Map
	reader *ringbuf.Reader
}

func NewLinuxRingReaderFromPinnedMap(pinnedMapPath string) (RingReader, error) {
	m, err := ciliumebpf.LoadPinnedMap(pinnedMapPath, nil)
	if err != nil {
		return nil, fmt.Errorf("load pinned ring map: %w", err)
	}
	reader, err := ringbuf.NewReader(m)
	if err != nil {
		_ = m.Close()
		return nil, fmt.Errorf("create ringbuf reader: %w", err)
	}
	return &linuxRingReader{m: m, reader: reader}, nil
}

func (r *linuxRingReader) Read() (RingRecord, error) {
	rec, err := r.reader.Read()
	if err != nil {
		return RingRecord{}, err
	}
	return RingRecord{
		RawSample: rec.RawSample,
		Remaining: uint64(rec.Remaining),
	}, nil
}

func (r *linuxRingReader) Close() error {
	if r.reader != nil {
		_ = r.reader.Close()
	}
	if r.m != nil {
		return r.m.Close()
	}
	return nil
}

type linuxPerfReader struct {
	m      *ciliumebpf.Map
	reader *perf.Reader
}

func NewLinuxPerfReaderFromPinnedMap(pinnedMapPath string, perCPUBufferBytes int) (PerfReader, error) {
	m, err := ciliumebpf.LoadPinnedMap(pinnedMapPath, nil)
	if err != nil {
		return nil, fmt.Errorf("load pinned perf map: %w", err)
	}
	reader, err := perf.NewReader(m, perCPUBufferBytes)
	if err != nil {
		_ = m.Close()
		return nil, fmt.Errorf("create perf reader: %w", err)
	}
	return &linuxPerfReader{m: m, reader: reader}, nil
}

func (r *linuxPerfReader) Read() (PerfRecord, error) {
	rec, err := r.reader.Read()
	if err != nil {
		return PerfRecord{}, err
	}
	return PerfRecord{
		RawSample:   rec.RawSample,
		LostSamples: rec.LostSamples,
	}, nil
}

func (r *linuxPerfReader) Close() error {
	if r.reader != nil {
		_ = r.reader.Close()
	}
	if r.m != nil {
		return r.m.Close()
	}
	return nil
}
