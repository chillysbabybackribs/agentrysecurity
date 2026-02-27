package ebpf

import (
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultPinRootDir = "/sys/fs/bpf/agentedr"
	DefaultRingMap    = "events_ringbuf"
	DefaultPerfMap    = "events_perf"
)

type PinnedMapPaths struct {
	Ring string
	Perf string
}

func ResolvePinnedMapPaths(ringEnv, perfEnv string) PinnedMapPaths {
	ring := strings.TrimSpace(ringEnv)
	perf := strings.TrimSpace(perfEnv)
	if ring == "" {
		ring = filepath.Join(DefaultPinRootDir, DefaultRingMap)
	}
	if perf == "" {
		perf = filepath.Join(DefaultPinRootDir, DefaultPerfMap)
	}
	return PinnedMapPaths{Ring: ring, Perf: perf}
}

func ExistingPinnedMapPaths(paths PinnedMapPaths) PinnedMapPaths {
	out := PinnedMapPaths{}
	if fileExists(paths.Ring) {
		out.Ring = paths.Ring
	}
	if fileExists(paths.Perf) {
		out.Perf = paths.Perf
	}
	return out
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}
