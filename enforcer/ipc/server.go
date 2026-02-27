package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentedr/enforcer/types"
)

type Evaluator interface {
	Evaluate(event *types.Event) types.Decision
}

type SessionGuard interface {
	ValidateAndTrack(event *types.Event) types.Decision
}

type EventStore interface {
	Insert(event *types.Event, decision types.Decision) error
}

type Server struct {
	socketPath  string
	evalTimeout time.Duration
	evaluator   Evaluator
	sessions    SessionGuard
	store       EventStore
	logger      *log.Logger
	onProcessed func(event *types.Event, decision types.Decision)
}

type peerCred struct {
	pid int32
	uid uint32
	gid uint32
}

func NewServer(socketPath string, evalTimeout time.Duration, evaluator Evaluator, sessions SessionGuard, store EventStore, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(os.Stderr, "agent-edr-ipc ", log.LstdFlags)
	}
	return &Server{
		socketPath:  socketPath,
		evalTimeout: evalTimeout,
		evaluator:   evaluator,
		sessions:    sessions,
		store:       store,
		logger:      logger,
	}
}

func (s *Server) Serve(ctx context.Context) error {
	_ = os.Remove(s.socketPath)
	ln, err := net.Listen("unixpacket", s.socketPath)
	if err != nil && shouldFallbackToUnixStream(err) {
		s.logger.Printf("unixpacket unavailable, falling back to unix stream: %v", err)
		ln, err = net.Listen("unix", s.socketPath)
	}
	if err != nil {
		return fmt.Errorf("listen unixpacket: %w", err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handleConn(conn)
	}
}

func shouldFallbackToUnixStream(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "operation not permitted") ||
		strings.Contains(msg, "protocol not supported") ||
		strings.Contains(msg, "not supported")
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()

	buf := make([]byte, 64*1024)
	n, err := conn.Read(buf)
	if err != nil {
		s.logger.Printf("read error: %v", err)
		return
	}

	var event types.Event
	if err := json.Unmarshal(buf[:n], &event); err != nil {
		_ = s.writeDecision(conn, types.Decision{
			Verdict: types.VerdictDeny, RuleID: "malformed-event", Reason: err.Error(),
		})
		return
	}

	peer, err := readPeerCred(conn)
	if err != nil {
		decision := types.Decision{
			Verdict: types.VerdictBlockHard,
			RuleID:  "peer-cred-unavailable",
			Reason:  err.Error(),
		}
		_ = s.store.Insert(&event, decision)
		_ = s.writeDecision(conn, decision)
		return
	}
	if decision := s.enforcePeerBinding(&event, peer); decision != nil {
		_ = s.store.Insert(&event, *decision)
		_ = s.writeDecision(conn, *decision)
		return
	}

	decision := s.ProcessEvent(&event)
	_ = s.writeDecision(conn, decision)
}

func (s *Server) ProcessEvent(event *types.Event) types.Decision {
	sessionDecision := s.sessions.ValidateAndTrack(event)
	if sessionDecision.Verdict != types.VerdictAllow {
		_ = s.store.Insert(event, sessionDecision)
		s.emitProcessed(event, sessionDecision)
		return sessionDecision
	}

	policyDecision, ok := s.evaluateFailClosed(event)
	if !ok {
		decision := types.Decision{
			Verdict: types.VerdictDeny,
			RuleID:  "fail-closed",
			Reason:  "policy evaluation failed or timed out",
		}
		_ = s.store.Insert(event, decision)
		s.emitProcessed(event, decision)
		return decision
	}

	if err := s.store.Insert(event, policyDecision); err != nil {
		decision := types.Decision{
			Verdict: types.VerdictDeny,
			RuleID:  "event-store-failure",
			Reason:  err.Error(),
		}
		s.emitProcessed(event, decision)
		return decision
	}
	s.emitProcessed(event, policyDecision)
	return policyDecision
}

func (s *Server) evaluateFailClosed(event *types.Event) (types.Decision, bool) {
	type result struct {
		decision types.Decision
		ok       bool
	}
	ch := make(chan result, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- result{ok: false}
			}
		}()
		ch <- result{decision: s.evaluator.Evaluate(event), ok: true}
	}()

	select {
	case r := <-ch:
		return r.decision, r.ok
	case <-time.After(s.evalTimeout):
		return types.Decision{}, false
	}
}

func (s *Server) writeDecision(conn net.Conn, decision types.Decision) error {
	b, err := json.Marshal(decision)
	if err != nil {
		return err
	}
	_, err = conn.Write(b)
	return err
}

func (s *Server) enforcePeerBinding(event *types.Event, peer *peerCred) *types.Decision {
	if peer == nil {
		d := types.Decision{
			Verdict: types.VerdictBlockHard,
			RuleID:  "peer-cred-unavailable",
			Reason:  "missing peer credentials",
		}
		return &d
	}

	if event.Action == nil {
		event.Action = map[string]any{}
	}
	event.Action["peer_pid"] = int64(peer.pid)
	event.Action["peer_uid"] = int64(peer.uid)
	event.Action["peer_gid"] = int64(peer.gid)

	rawPID, hasPID := event.Action["pid"]
	if !hasPID {
		return nil
	}
	pid, ok := parseInt64(rawPID)
	if !ok {
		d := types.Decision{
			Verdict: types.VerdictBlockHard,
			RuleID:  "peer-cred-invalid-pid",
			Reason:  "action.pid must be an integer",
		}
		return &d
	}
	if pid != int64(peer.pid) {
		d := types.Decision{
			Verdict: types.VerdictBlockHard,
			RuleID:  "peer-cred-mismatch",
			Reason:  fmt.Sprintf("action.pid=%d does not match peer pid=%d", pid, peer.pid),
		}
		return &d
	}
	return nil
}

func readPeerCred(conn net.Conn) (*peerCred, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, errors.New("connection is not unix")
	}
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return nil, err
	}

	var (
		cred  *syscall.Ucred
		opErr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		cred, opErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	if opErr != nil {
		return nil, opErr
	}
	if cred == nil {
		return nil, errors.New("empty peer credentials")
	}

	return &peerCred{
		pid: cred.Pid,
		uid: cred.Uid,
		gid: cred.Gid,
	}, nil
}

func parseInt64(v any) (int64, bool) {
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

func (s *Server) SetProcessedHook(hook func(event *types.Event, decision types.Decision)) {
	s.onProcessed = hook
}

func (s *Server) emitProcessed(event *types.Event, decision types.Decision) {
	if s.onProcessed == nil || event == nil {
		return
	}
	s.onProcessed(event, decision)
}
