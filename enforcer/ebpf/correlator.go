package ebpf

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentedr/enforcer/types"
)

type CorrelationAlert struct {
	EventType string
	Message   string
	Action    map[string]any
}

type Correlator struct {
	mu                  sync.Mutex
	window              time.Duration
	monitoredPIDTTL     time.Duration
	alertCooldown       time.Duration
	byKey               map[string][]int64
	monitoredPIDs       map[int64]int64 // pid -> last_seen_ns
	lastAlertByKindPID  map[string]int64
	allowlistedRootPIDs map[int64]struct{}
}

func NewCorrelator(window time.Duration) *Correlator {
	return NewCorrelatorWithConfig(CorrelatorConfig{
		Window:          window,
		MonitoredPIDTTL: 5 * time.Minute,
		AlertCooldown:   2 * time.Second,
	})
}

type CorrelatorConfig struct {
	Window          time.Duration
	MonitoredPIDTTL time.Duration
	AlertCooldown   time.Duration
	AllowlistedPIDs []int64
}

func NewCorrelatorWithConfig(cfg CorrelatorConfig) *Correlator {
	if cfg.Window <= 0 {
		cfg.Window = 2 * time.Second
	}
	if cfg.MonitoredPIDTTL <= 0 {
		cfg.MonitoredPIDTTL = 5 * time.Minute
	}
	if cfg.AlertCooldown <= 0 {
		cfg.AlertCooldown = 2 * time.Second
	}
	allowlist := make(map[int64]struct{}, len(cfg.AllowlistedPIDs))
	for _, pid := range cfg.AllowlistedPIDs {
		if pid > 0 {
			allowlist[pid] = struct{}{}
		}
	}
	return &Correlator{
		window:              cfg.Window,
		monitoredPIDTTL:     cfg.MonitoredPIDTTL,
		alertCooldown:       cfg.AlertCooldown,
		byKey:               make(map[string][]int64),
		monitoredPIDs:       make(map[int64]int64),
		lastAlertByKindPID:  make(map[string]int64),
		allowlistedRootPIDs: allowlist,
	}
}

func (c *Correlator) ObserveSDK(event *types.Event, decision types.Decision) {
	if event == nil || event.AttestationToken == "" {
		return
	}
	pid, ok := eventPID(event)
	if !ok {
		return
	}
	kinds := kindsForEventType(event.EventType)
	if len(kinds) == 0 {
		return
	}
	ts := event.TimestampNS
	if ts == 0 {
		ts = time.Now().UnixNano()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.monitoredPIDs[pid] = ts
	c.pruneMonitoredPIDs(ts)
	for _, k := range kinds {
		key := makeKey(k, pid)
		c.byKey[key] = append(c.pruneExpired(c.byKey[key], ts), ts)
	}
}

func (c *Correlator) ObserveKernel(event KernelEvent) *CorrelationAlert {
	if event.PID <= 0 || event.Kind == "" {
		return nil
	}
	ts := event.TimestampNS
	if ts == 0 {
		ts = time.Now().UnixNano()
	}

	key := makeKey(event.Kind, int64(event.PID))
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneMonitoredPIDs(ts)
	if !c.isPIDMonitored(int64(event.PID)) {
		return nil
	}

	list := c.pruneExpired(c.byKey[key], ts)
	if len(list) > 0 {
		// Consume one attested match to avoid unlimited reuse.
		c.byKey[key] = list[1:]
		return nil
	}
	c.byKey[key] = list

	alertKey := makeKey(event.Kind, int64(event.PID))
	if lastNS, ok := c.lastAlertByKindPID[alertKey]; ok {
		if ts-lastNS < c.alertCooldown.Nanoseconds() {
			return nil
		}
	}
	c.lastAlertByKindPID[alertKey] = ts

	return &CorrelationAlert{
		EventType: "security_unattested_process",
		Message:   "kernel event has no matching SDK-attested event in correlation window",
		Action: map[string]any{
			"kind":         event.Kind,
			"pid":          event.PID,
			"tid":          event.TID,
			"uid":          event.UID,
			"gid":          event.GID,
			"comm":         event.Comm,
			"source":       event.Source,
			"timestamp_ns": ts,
		},
	}
}

func (c *Correlator) pruneExpired(in []int64, nowNS int64) []int64 {
	if len(in) == 0 {
		return in
	}
	cutoff := nowNS - c.window.Nanoseconds()
	out := in[:0]
	for _, ts := range in {
		if ts >= cutoff {
			out = append(out, ts)
		}
	}
	return out
}

func kindsForEventType(eventType string) []string {
	switch eventType {
	case "exec":
		return []string{"execve"}
	case "file_open", "file_write":
		return []string{"openat"}
	case "net_connect", "net_dns":
		return []string{"connect"}
	default:
		return nil
	}
}

func eventPID(event *types.Event) (int64, bool) {
	if event.Action == nil {
		return 0, false
	}
	if pid, ok := toInt64(event.Action["pid"]); ok {
		return pid, true
	}
	if pid, ok := toInt64(event.Action["peer_pid"]); ok {
		return pid, true
	}
	return 0, false
}

func makeKey(kind string, pid int64) string {
	return fmt.Sprintf("%s:%d", kind, pid)
}

func (c *Correlator) pruneMonitoredPIDs(nowNS int64) {
	if len(c.monitoredPIDs) == 0 {
		return
	}
	cutoff := nowNS - c.monitoredPIDTTL.Nanoseconds()
	for pid, seen := range c.monitoredPIDs {
		if seen < cutoff {
			delete(c.monitoredPIDs, pid)
		}
	}
}

func (c *Correlator) isPIDMonitored(pid int64) bool {
	if pid <= 0 {
		return false
	}
	if _, ok := c.allowlistedRootPIDs[pid]; ok {
		return true
	}
	_, ok := c.monitoredPIDs[pid]
	return ok
}

func ParsePIDAllowlist(raw string) []int64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]int64, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64)
		if err == nil && n > 0 {
			out = append(out, n)
		}
	}
	return out
}

func toInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int32:
		return int64(x), true
	case int64:
		return x, true
	case uint32:
		return int64(x), true
	case float64:
		return int64(x), x == float64(int64(x))
	case string:
		n, err := strconv.ParseInt(x, 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}
