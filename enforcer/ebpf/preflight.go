package ebpf

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
)

const (
	capSysAdmin = 21
	capPerfmon  = 38
	capBPF      = 39
)

type PreflightConfig struct {
	Require        bool
	GOOS           string
	BTFPath        string
	ProcStatusPath string
	EffectiveUID   int
}

func DefaultPreflightConfig(require bool) PreflightConfig {
	return PreflightConfig{
		Require:        require,
		GOOS:           runtime.GOOS,
		BTFPath:        "/sys/kernel/btf/vmlinux",
		ProcStatusPath: "/proc/self/status",
		EffectiveUID:   os.Geteuid(),
	}
}

func RunPreflight(cfg PreflightConfig) error {
	if !cfg.Require {
		return nil
	}
	if cfg.GOOS != "linux" {
		return fmt.Errorf("eBPF preflight failed: unsupported OS %q", cfg.GOOS)
	}
	if err := ensureFileExists(cfg.BTFPath); err != nil {
		return fmt.Errorf("eBPF preflight failed: missing kernel BTF at %s: %w", cfg.BTFPath, err)
	}
	if cfg.EffectiveUID == 0 {
		return nil
	}

	caps, err := readEffectiveCaps(cfg.ProcStatusPath)
	if err != nil {
		return fmt.Errorf("eBPF preflight failed: %w", err)
	}
	hasBPF := hasCapability(caps, capBPF)
	hasPerf := hasCapability(caps, capPerfmon)
	hasAdmin := hasCapability(caps, capSysAdmin)
	if !hasBPF || (!hasPerf && !hasAdmin) {
		return fmt.Errorf(
			"eBPF preflight failed: need CAP_BPF and (CAP_PERFMON or CAP_SYS_ADMIN), got cap_bpf=%t cap_perfmon=%t cap_sys_admin=%t",
			hasBPF, hasPerf, hasAdmin,
		)
	}
	return nil
}

func ensureFileExists(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return errors.New("path is a directory")
	}
	return nil
}

func readEffectiveCaps(procStatusPath string) (uint64, error) {
	f, err := os.Open(procStatusPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, errors.New("CapEff line malformed")
		}
		mask, err := strconv.ParseUint(fields[1], 16, 64)
		if err != nil {
			return 0, fmt.Errorf("parse CapEff: %w", err)
		}
		return mask, nil
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return 0, errors.New("CapEff not found in proc status")
}

func hasCapability(mask uint64, capBit int) bool {
	if capBit < 0 || capBit >= 64 {
		return false
	}
	return (mask & (uint64(1) << capBit)) != 0
}
