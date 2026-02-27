package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	console "agentedr/console"
	consoleapi "agentedr/console/api"
	"agentedr/enforcer/ebpf"
	"agentedr/enforcer/events"
	"agentedr/enforcer/ipc"
	"agentedr/enforcer/policy"
	"agentedr/enforcer/session"
	"agentedr/enforcer/telemetry"
	"agentedr/enforcer/types"

)

type startupConfig struct {
	SocketPath              string
	PolicyPath              string
	EventsDB                string
	EvalTimeout             time.Duration
	SecureMode              bool
	RequireEBPFCheck        bool
	EnableObserver          bool
	ObserverMode            string
	RingMapPath             string
	PerfMapPath             string
	PerfBufferBytes         int
	CorrelationWindow       time.Duration
	CorrelationPIDTTL       time.Duration
	CorrelationCooldown     time.Duration
	CorrelationPIDAllowlist []int64
}

func main() {
	var (
		socketPath  = flag.String("socket", "/tmp/agent-edr.sock", "unixpacket socket path")
		policyPath  = flag.String("policy", "../policies/exec-allowlist-v1.yaml", "path to policy yaml")
		eventsDB    = flag.String("events-db", "./events.db", "sqlite events db path")
		evalTimeout = flag.Duration("eval-timeout", 5*time.Millisecond, "max policy evaluation latency")
		consoleAddr = flag.String("console-addr", "127.0.0.1:8080", "console UI listen address (empty to disable)")
		metricsDB   = flag.String("metrics-db", "./metrics.db", "sqlite metrics db path")
		telemSocket = flag.String("telem-socket", "/tmp/agent-edr-telem.sock", "telemetry unix socket path")
	)
	flag.Parse()

	pubB64 := os.Getenv("AGENT_EDR_ED25519_PUBKEY_B64")
	if pubB64 == "" {
		log.Fatal("AGENT_EDR_ED25519_PUBKEY_B64 is required")
	}
	pubRaw, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		log.Fatalf("decode AGENT_EDR_ED25519_PUBKEY_B64: %v", err)
	}
	if len(pubRaw) != ed25519.PublicKeySize {
		log.Fatalf("invalid Ed25519 public key length: %d", len(pubRaw))
	}

	engine, err := policy.LoadFile(*policyPath)
	if err != nil {
		log.Fatalf("load policy: %v", err)
	}
	cfg := startupConfig{
		SocketPath:              *socketPath,
		PolicyPath:              *policyPath,
		EventsDB:                *eventsDB,
		EvalTimeout:             *evalTimeout,
		SecureMode:              readSecureMode(),
		RequireEBPFCheck:        readRequireEBPF(),
		EnableObserver:          readEnableObserver(),
		ObserverMode:            readObserverMode(),
		RingMapPath:             strings.TrimSpace(os.Getenv("AGENT_EDR_EBPF_RING_MAP_PATH")),
		PerfMapPath:             strings.TrimSpace(os.Getenv("AGENT_EDR_EBPF_PERF_MAP_PATH")),
		PerfBufferBytes:         readPerfBufferBytes(),
		CorrelationWindow:       readDurationMs("AGENT_EDR_CORRELATION_WINDOW_MS", 2000),
		CorrelationPIDTTL:       readDurationMs("AGENT_EDR_CORRELATION_PID_TTL_MS", 300000),
		CorrelationCooldown:     readDurationMs("AGENT_EDR_CORRELATION_COOLDOWN_MS", 2000),
		CorrelationPIDAllowlist: ebpf.ParsePIDAllowlist(os.Getenv("AGENT_EDR_CORRELATION_PID_ALLOWLIST")),
	}
	resolvedPins := ebpf.ResolvePinnedMapPaths(cfg.RingMapPath, cfg.PerfMapPath)
	cfg.RingMapPath = resolvedPins.Ring
	cfg.PerfMapPath = resolvedPins.Perf
	if err := validateStartupConfig(cfg, engine); err != nil {
		log.Fatalf("invalid startup config: %v", err)
	}
	if err := ebpf.RunPreflight(ebpf.DefaultPreflightConfig(cfg.RequireEBPFCheck)); err != nil {
		log.Fatalf("invalid ebpf runtime preflight: %v", err)
	}

	store, err := events.NewSQLite(*eventsDB)
	if err != nil {
		log.Fatalf("open event store: %v", err)
	}
	defer store.Close()

	mstore, err := telemetry.NewMetricsStore(*metricsDB)
	if err != nil {
		log.Fatalf("open metrics store: %v", err)
	}
	defer mstore.Close()

	sessions := session.NewManager(ed25519.PublicKey(pubRaw))
	server := ipc.NewServer(*socketPath, *evalTimeout, engine, sessions, store, log.Default())

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	ingestor := telemetry.NewIngestor(*telemSocket, mstore)
	go func() {
		if err := ingestor.Serve(ctx); err != nil {
			log.Printf("telemetry ingestor error: %v", err)
		}
	}()

	correlator := ebpf.NewCorrelatorWithConfig(ebpf.CorrelatorConfig{
		Window:          cfg.CorrelationWindow,
		MonitoredPIDTTL: cfg.CorrelationPIDTTL,
		AlertCooldown:   cfg.CorrelationCooldown,
		AllowlistedPIDs: cfg.CorrelationPIDAllowlist,
	})

	// Live event bus — feeds SSE in the console.
	consoleBus := consoleapi.NewBus()

	server.SetProcessedHook(func(event *types.Event, decision types.Decision) {
		correlator.ObserveSDK(event, decision)
		consoleBus.Publish(event, decision)
	})

	if cfg.EnableObserver {
		observer, err := buildObserverFromConfig(cfg)
		if err != nil {
			log.Fatalf("build observer from config: %v", err)
		}
		kernelCh, healthCh, err := observer.Start(ctx)
		if err != nil {
			log.Fatalf("start ebpf observer: %v", err)
		}
		go func() {
			for ke := range kernelCh {
				log.Printf("ebpf kernel event observed kind=%s pid=%d tid=%d", ke.Kind, ke.PID, ke.TID)
				alert := correlator.ObserveKernel(ke)
				if alert != nil {
					eventID, err := store.InsertSecurityEvent(alert.EventType, ke.Source, alert.Message, alert.Action)
					if err != nil {
						log.Printf("security alert persist failed: %v", err)
						continue
					}
					log.Printf("security alert persisted event_id=%s type=%s kind=%s pid=%d", eventID, alert.EventType, ke.Kind, ke.PID)
				}
			}
		}()
		go func() {
			for h := range healthCh {
				eventID, err := store.InsertObserverHealth(h.Source, h.Status, h.Message, h.ActionPayload())
				if err != nil {
					log.Printf("observer health persist failed: %v", err)
					continue
				}
				log.Printf("observer health persisted event_id=%s source=%s status=%s loss_ringbuf=%d loss_perfbuf=%d",
					eventID, h.Source, h.Status, h.LossRingBuf, h.LossPerfBuf)
			}
		}()
	}

	// Start management console.
	if *consoleAddr != "" {
		consoleDB, err := consoleapi.NewSQLiteDB(*eventsDB)
		if err != nil {
			log.Fatalf("open console db: %v", err)
		}
		defer consoleDB.Close()

		// Open a read-only connection to metrics.db for the console
		var metricsDBConn *sql.DB
		if mc, err := consoleapi.NewSQLiteDB(*metricsDB); err != nil {
			log.Printf("open metrics db for console: %v (sessions endpoint disabled)", err)
		} else {
			metricsDBConn = mc
			defer metricsDBConn.Close()
		}

		meta := consoleapi.EnforcerMeta{
			StartedAt:    time.Now(),
			SocketPath:   *socketPath,
			PolicyID:     engine.PolicyID(),
			PolicyHash:   engine.Hash(),
			ObserverMode: cfg.ObserverMode,
		}
		consoleServer := consoleapi.NewServer(consoleDB, metricsDBConn, consoleBus, meta, log.Default())
		consoleServer.SetStatic(console.StaticFiles)
		go func() {
			if err := consoleServer.Serve(ctx, *consoleAddr); err != nil {
				log.Printf("console server error: %v", err)
			}
		}()
	}

	log.Printf("agent-edr enforcer starting socket=%s policy=%s", *socketPath, *policyPath)
	if err := server.Serve(ctx); err != nil {
		log.Fatalf("server exited with error: %v", err)
	}
}

func validateStartupConfig(cfg startupConfig, engine *policy.Engine) error {
	if strings.TrimSpace(cfg.SocketPath) == "" {
		return errors.New("socket path is required")
	}
	if !filepath.IsAbs(cfg.SocketPath) {
		return errors.New("socket path must be absolute")
	}
	if len(cfg.SocketPath) > 107 {
		return errors.New("socket path exceeds AF_UNIX limit (107 bytes max)")
	}
	if strings.TrimSpace(cfg.PolicyPath) == "" {
		return errors.New("policy path is required")
	}
	if strings.TrimSpace(cfg.EventsDB) == "" {
		return errors.New("events-db path is required")
	}
	if cfg.EvalTimeout <= 0 {
		return errors.New("eval-timeout must be > 0")
	}
	if cfg.EvalTimeout > 100*time.Millisecond {
		return errors.New("eval-timeout must be <= 100ms")
	}
	if cfg.SecureMode && engine.DefaultVerdict() != "DENY" {
		return errors.New("secure mode requires policy default_verdict=DENY")
	}
	if cfg.EnableObserver {
		switch cfg.ObserverMode {
		case "", "noop":
		case "ringperf":
			existing := ebpf.ExistingPinnedMapPaths(ebpf.PinnedMapPaths{
				Ring: cfg.RingMapPath,
				Perf: cfg.PerfMapPath,
			})
			if existing.Ring == "" && existing.Perf == "" {
				return fmt.Errorf(
					"ringperf observer mode requires pinned maps (checked ring=%s perf=%s)",
					cfg.RingMapPath, cfg.PerfMapPath,
				)
			}
			if cfg.PerfBufferBytes <= 0 {
				return errors.New("perf buffer bytes must be > 0")
			}
		default:
			return fmt.Errorf("unsupported observer mode: %s", cfg.ObserverMode)
		}
	}
	if err := validateSocketParentSecurity(cfg.SocketPath); err != nil {
		return err
	}
	return nil
}

func readSecureMode() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("AGENT_EDR_SECURE_MODE")))
	if v == "" {
		return true
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return true
	}
	return b
}

func readRequireEBPF() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("AGENT_EDR_REQUIRE_EBPF")))
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false
	}
	return b
}

func readEnableObserver() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("AGENT_EDR_ENABLE_EBPF_OBSERVER")))
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false
	}
	return b
}

func readObserverMode() string {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("AGENT_EDR_EBPF_OBSERVER_MODE")))
	if v == "" {
		return "noop"
	}
	return v
}

func readPerfBufferBytes() int {
	v := strings.TrimSpace(os.Getenv("AGENT_EDR_EBPF_PERF_BUFFER_BYTES"))
	if v == "" {
		return 4096
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 4096
	}
	return n
}

func readDurationMs(envKey string, defaultMS int) time.Duration {
	v := strings.TrimSpace(os.Getenv(envKey))
	if v == "" {
		return time.Duration(defaultMS) * time.Millisecond
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return time.Duration(defaultMS) * time.Millisecond
	}
	return time.Duration(n) * time.Millisecond
}

func buildObserverFromConfig(cfg startupConfig) (ebpf.Observer, error) {
	switch cfg.ObserverMode {
	case "", "noop":
		return ebpf.NewNoopObserver(2 * time.Second), nil
	case "ringperf":
		var ringReader ebpf.RingReader
		var perfReader ebpf.PerfReader
		var err error
		existing := ebpf.ExistingPinnedMapPaths(ebpf.PinnedMapPaths{
			Ring: cfg.RingMapPath,
			Perf: cfg.PerfMapPath,
		})
		if existing.Ring != "" {
			ringReader, err = ebpf.NewLinuxRingReaderFromPinnedMap(cfg.RingMapPath)
			if err != nil {
				return nil, fmt.Errorf("init ring reader: %w", err)
			}
		}
		if existing.Perf != "" {
			perfReader, err = ebpf.NewLinuxPerfReaderFromPinnedMap(cfg.PerfMapPath, cfg.PerfBufferBytes)
			if err != nil {
				if ringReader != nil {
					_ = ringReader.Close()
				}
				return nil, fmt.Errorf("init perf reader: %w", err)
			}
		}
		return ebpf.NewRingPerfObserver("ebpf/ringperf", ringReader, perfReader, ebpf.DecodeJSONKernelEvent, 2*time.Second), nil
	default:
		return nil, fmt.Errorf("unsupported observer mode: %s", cfg.ObserverMode)
	}
}

func validateSocketParentSecurity(socketPath string) error {
	parent := filepath.Dir(socketPath)
	info, err := os.Stat(parent)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("socket parent path is not a directory")
	}
	mode := info.Mode().Perm()
	worldWritable := mode&0o002 != 0
	sticky := info.Mode()&os.ModeSticky != 0
	if worldWritable && !sticky {
		return errors.New("socket parent directory is world-writable without sticky bit")
	}
	return nil
}
