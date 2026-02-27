package ebpf

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunPreflight_NotRequiredNoop(t *testing.T) {
	err := RunPreflight(PreflightConfig{
		Require: false,
		GOOS:    "darwin",
	})
	if err != nil {
		t.Fatalf("expected nil when not required, got %v", err)
	}
}

func TestRunPreflight_RequiresLinux(t *testing.T) {
	err := RunPreflight(PreflightConfig{
		Require: true,
		GOOS:    "darwin",
		BTFPath: "/tmp/missing",
	})
	if err == nil {
		t.Fatal("expected unsupported OS error")
	}
}

func TestRunPreflight_MissingBTFFails(t *testing.T) {
	err := RunPreflight(PreflightConfig{
		Require:        true,
		GOOS:           "linux",
		BTFPath:        "/tmp/does-not-exist-vmlinux",
		ProcStatusPath: "/proc/self/status",
		EffectiveUID:   1000,
	})
	if err == nil {
		t.Fatal("expected missing BTF error")
	}
}

func TestRunPreflight_NonRootNeedsCapabilities(t *testing.T) {
	td := t.TempDir()
	btf := filepath.Join(td, "vmlinux")
	if err := os.WriteFile(btf, []byte("x"), 0644); err != nil {
		t.Fatalf("write btf: %v", err)
	}
	procStatus := filepath.Join(td, "status")
	if err := os.WriteFile(procStatus, []byte("Name:\ttest\nCapEff:\t0000000000000000\n"), 0644); err != nil {
		t.Fatalf("write status: %v", err)
	}
	err := RunPreflight(PreflightConfig{
		Require:        true,
		GOOS:           "linux",
		BTFPath:        btf,
		ProcStatusPath: procStatus,
		EffectiveUID:   1000,
	})
	if err == nil {
		t.Fatal("expected capability error")
	}
}

func TestRunPreflight_NonRootWithBPFAndPerfmonPasses(t *testing.T) {
	td := t.TempDir()
	btf := filepath.Join(td, "vmlinux")
	if err := os.WriteFile(btf, []byte("x"), 0644); err != nil {
		t.Fatalf("write btf: %v", err)
	}
	mask := (uint64(1) << capBPF) | (uint64(1) << capPerfmon)
	procStatus := filepath.Join(td, "status")
	if err := os.WriteFile(procStatus, []byte("Name:\ttest\nCapEff:\t"+toHex(mask)+"\n"), 0644); err != nil {
		t.Fatalf("write status: %v", err)
	}
	err := RunPreflight(PreflightConfig{
		Require:        true,
		GOOS:           "linux",
		BTFPath:        btf,
		ProcStatusPath: procStatus,
		EffectiveUID:   1000,
	})
	if err != nil {
		t.Fatalf("expected pass, got %v", err)
	}
}

func TestRunPreflight_RootPassesWithoutCapabilityCheck(t *testing.T) {
	td := t.TempDir()
	btf := filepath.Join(td, "vmlinux")
	if err := os.WriteFile(btf, []byte("x"), 0644); err != nil {
		t.Fatalf("write btf: %v", err)
	}
	procStatus := filepath.Join(td, "status")
	if err := os.WriteFile(procStatus, []byte("Name:\ttest\nCapEff:\t0000000000000000\n"), 0644); err != nil {
		t.Fatalf("write status: %v", err)
	}
	err := RunPreflight(PreflightConfig{
		Require:        true,
		GOOS:           "linux",
		BTFPath:        btf,
		ProcStatusPath: procStatus,
		EffectiveUID:   0,
	})
	if err != nil {
		t.Fatalf("expected pass for root, got %v", err)
	}
}

func toHex(v uint64) string {
	return lowerHex(v)
}

func lowerHex(v uint64) string {
	const table = "0123456789abcdef"
	out := make([]byte, 16)
	for i := 15; i >= 0; i-- {
		out[i] = table[v&0xf]
		v >>= 4
	}
	return string(out)
}
