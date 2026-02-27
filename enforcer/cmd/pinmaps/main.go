package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	ciliumebpf "github.com/cilium/ebpf"
)

func main() {
	var (
		pinRoot     = flag.String("pin-root", "/sys/fs/bpf/agentedr", "bpffs directory where maps are pinned")
		ringName    = flag.String("ring-name", "events_ringbuf", "pinned ring buffer map name")
		perfName    = flag.String("perf-name", "events_perf", "pinned perf-event array map name")
		ringEntries = flag.Uint("ring-entries", 1<<20, "ring buffer size in bytes")
		force       = flag.Bool("force", false, "replace existing pinned maps")
	)
	flag.Parse()

	if err := os.MkdirAll(*pinRoot, 0755); err != nil {
		fatalf("mkdir pin-root %s: %v", *pinRoot, err)
	}

	ringPath := filepath.Join(*pinRoot, *ringName)
	perfPath := filepath.Join(*pinRoot, *perfName)

	if err := createAndPinMap(ringPath, &ciliumebpf.MapSpec{
		Name:       *ringName,
		Type:       ciliumebpf.RingBuf,
		MaxEntries: uint32(*ringEntries),
	}, *force); err != nil {
		fatalf("create ring map: %v", err)
	}

	if err := createAndPinMap(perfPath, &ciliumebpf.MapSpec{
		Name:       *perfName,
		Type:       ciliumebpf.PerfEventArray,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: uint32(runtime.NumCPU()),
	}, *force); err != nil {
		fatalf("create perf map: %v", err)
	}

	fmt.Printf("Pinned maps:\n")
	fmt.Printf("  ring: %s\n", ringPath)
	fmt.Printf("  perf: %s\n", perfPath)
}

func createAndPinMap(pinPath string, spec *ciliumebpf.MapSpec, force bool) error {
	if _, err := os.Stat(pinPath); err == nil {
		if !force {
			return nil
		}
		if err := os.Remove(pinPath); err != nil {
			return fmt.Errorf("remove existing pinned map %s: %w", pinPath, err)
		}
	}

	m, err := ciliumebpf.NewMap(spec)
	if err != nil {
		return fmt.Errorf("new map %s: %w", spec.Name, err)
	}
	defer m.Close()

	if err := m.Pin(pinPath); err != nil {
		return fmt.Errorf("pin map %s at %s: %w", spec.Name, pinPath, err)
	}
	return nil
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
