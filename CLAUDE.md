# Agent EDR

Deterministic endpoint detection and response for AI agents. Intercepts agent syscall intents at the OS boundary, evaluates them against ordered policy rules, and enforces ALLOW/DENY/BLOCK_HARD verdicts — all locally, all synchronously, with <5ms P99 latency.

## Current Phase

**Phase 0** — Core enforcement loop (no eBPF). In progress.
> Update this line when a phase begins or completes.

## Architecture (read before touching any code)

The design doc lives at `docs/plans/2026-02-27-agent-edr-design.md`. Read it fully before proposing changes. The architecture has four components:

1. **SDK/Context Bridge** — lives in agent process, signs every syscall intent with session token (JWT + Ed25519), sends pre-call event to enforcer via Unix socket, blocks until verdict. Budget: <1ms.
2. **Enforcer Daemon** — local daemon with eBPF probes (read-only observation) + seccomp-bpf (syscall filtering) + user-mode interceptor. Contains the policy engine (deterministic, first-match-wins ordered rules). Budget: <5ms total fast path.
3. **Probabilistic Detector** — optional, async only. Consumes event stream, outputs triage scores. NEVER modifies verdicts (INV-08).
4. **Management Console** — policy authoring, alert triage, session management. CLI + HTTP API.

## Tech Stack

| Layer | Technology |
|---|---|
| Enforcer daemon | Go (primary) |
| eBPF probes | libbpf + CO-RE |
| Syscall interception | seccomp-bpf TRAP mode |
| SDK shim (MVP) | Python (ctypes + os monkey-patch) |
| IPC | Unix domain socket (SOCK_SEQPACKET) |
| Policy engine | Go, no external deps |
| Event store | SQLite WAL (local), NDJSON over HTTPS (remote) |
| Attestation | Ed25519 JWT |
| Console | CLI + JSON over HTTP |

### Runtime Flags

- `AGENT_EDR_SECURE_MODE` (default `true`): enforces secure startup constraints (e.g., policy `default_verdict=DENY`).
- `AGENT_EDR_REQUIRE_EBPF` (default `false`): when `true`, startup runs Linux eBPF preflight checks (OS, BTF availability, effective capability requirements) and fails fast on mismatch.
- `AGENT_EDR_ENABLE_EBPF_OBSERVER` (default `false`): enables Phase 1 observer scaffolding that emits kernel-observer health/loss telemetry events into the local event store. This path does not alter policy verdict authority.
- `AGENT_EDR_EBPF_OBSERVER_MODE` (default `noop`): `noop` or `ringperf`.
- `AGENT_EDR_EBPF_RING_MAP_PATH` (default `/sys/fs/bpf/agentedr/events_ringbuf`): pinned ring buffer map path used by `ringperf` mode.
- `AGENT_EDR_EBPF_PERF_MAP_PATH` (default `/sys/fs/bpf/agentedr/events_perf`): pinned perf-event map path used by `ringperf` mode.
- `AGENT_EDR_EBPF_PERF_BUFFER_BYTES` (default `4096`): per-CPU perf reader buffer size for `ringperf` mode.
- `AGENT_EDR_CORRELATION_WINDOW_MS` (default `2000`): max time delta for matching kernel events to SDK-attested events.
- `AGENT_EDR_CORRELATION_PID_TTL_MS` (default `300000`): how long a PID remains in the monitored PID set after attested activity.
- `AGENT_EDR_CORRELATION_COOLDOWN_MS` (default `2000`): dedup cooldown for repeated `security_unattested_process` alerts per `(kind,pid)`.
- `AGENT_EDR_CORRELATION_PID_ALLOWLIST` (default empty): comma-separated PID list always included in correlation scope (useful for manual validation).

### Manual Scripts

- `scripts/manual-acceptance-phase0.sh`: full manual acceptance of enforcement path (`ALLOW`/`DENY`/`BLOCK_HARD`) and SQLite verification.
- `scripts/manual-observer-ringperf.sh`: manual observer validation in `ringperf` mode; requires pinned eBPF maps to exist. On hosts where `/sys/fs/bpf` is root-only, run via `sudo`.
- `scripts/setup-ebpf-pinned-maps.sh`: creates/pins default observer maps (`events_ringbuf`, `events_perf`) under bpffs (usually requires root).
- `scripts/load-ebpf-observer.sh`: compiles and attaches real tracepoint eBPF observer programs (`sys_enter_execve`, `sys_enter_openat`, `sys_enter_connect`) and pins links/maps under `/sys/fs/bpf/agentedr` (requires `clang` + root).

## Platform Strategy (MVP)

- MVP enforcement target is **Linux**.
- MVP IPC transport is **Unix domain socket (`SOCK_SEQPACKET`)**.
- Build core logic as OS-agnostic packages (`policy`, `session`, `events`, event schema).
- Keep `ipc` and interception behind interfaces so additional providers can be added later without rewriting core policy logic.

**Go module path:** `agentedr/enforcer`

**Running tests:**
```
# Unit + invariant tests (Go)
cd enforcer && go test ./...

# Integration tests (require running enforcer)
cd tests/integration && go test ./...

# Python SDK tests
cd sdk/python && python -m pytest

# All invariant tests by name
cd enforcer && go test ./... -run TestInv
```

Use Go for new enforcer code unless told otherwise. Use Python for SDK shim code. TypeScript only for console web UI if/when we build one.

## Security Invariants (NEVER violate these)

```
INV-01  Fail-closed: no verdict within budget → DENY all
INV-02  No enforcement bypass: every OS primitive goes through enforcer
INV-03  BLOCK_HARD is terminal: session killed, no recovery
INV-04  No valid attestation → BLOCK_HARD immediately
INV-05  Seq-no gap or replay → BLOCK_HARD
INV-06  Secrets touched → all egress denied for session lifetime
INV-07  Tool baseline is immutable per session
INV-08  Detector has zero enforcement authority
INV-09  Policy is sole source of truth for verdicts
INV-10  Event log is append-only
```

If you are about to write code that could violate an invariant, STOP and flag it. Do not proceed.

## Invariant Enforcement Map

Where each invariant must be enforced in code. Touch these packages → check these invariants.

| Invariant | Package(s) | What to verify |
|---|---|---|
| INV-01 Fail-closed | `enforcer/ipc`, `enforcer/policy` | Timeout/crash path defaults to DENY, not ALLOW |
| INV-02 No bypass | `enforcer/ipc`, `sdk/python` | Every SDK call blocks on socket; no fast-path skips policy eval |
| INV-03 BLOCK_HARD terminal | `enforcer/session` | Tombstoned session_id rejects all subsequent events |
| INV-04 Attestation required | `enforcer/session` | Missing/expired/mismatched JWT → BLOCK_HARD before policy eval |
| INV-05 Seq-no monotonic | `enforcer/session` | Gap, replay, or out-of-order → BLOCK_HARD |
| INV-06 Secrets-then-egress | `enforcer/session`, `enforcer/policy` | `secrets_touched` flag is append-only; net_connect/net_dns after flag → BLOCK_HARD |
| INV-07 Tool baseline immutable | `enforcer/session` | Baseline set at session_start; mismatch on tool_invoke → BLOCK_HARD |
| INV-08 Detector read-only | `detector/` | Detector writes to event store only; no IPC path to policy engine |
| INV-09 Policy sole source | `enforcer/policy` | No verdict injection from console, detector, or remote API |
| INV-10 Log append-only | `enforcer/events` | No UPDATE/DELETE on event rows; WAL mode; no truncation |

## Implementation Phases

We are building in this order. Do not skip ahead.

- **Phase 0:** Core enforcement loop (no eBPF). Enforcer daemon + Unix socket IPC + Python SDK shim + YAML policy engine + JWT attestation + seq-no tracking + SQLite event store.
- **Phase 1:** eBPF observation layer. Load eBPF programs, correlate with SDK events, detect unattested processes.
- **Phase 2:** seccomp-bpf enforcement. Hard syscall interception replaces SDK monkey-patch as enforcement layer.
- **Phase 3:** Stateful rules + tool integrity. Session flags, secrets-then-egress, tool baseline hashing.
- **Phase 4:** Probabilistic detector (optional, async).

## Production Hardening Priorities

These are required for production readiness and should be implemented as part of Phase 1/2 execution, not deferred to a rewrite:

- **JWT hardening:** enforce `aud`, token `typ`, issuer-key binding, and replay ID (`jti`) strategy in `enforcer/session` (RFC 8725 / RFC 7519 alignment).
- **IPC peer identity:** enforce Unix peer credentials (`SO_PEERCRED`/`SCM_CREDENTIALS`) in `enforcer/ipc`; do not trust client JSON identity fields alone.
- **seccomp guardrails:** require architecture checks and explicit ptrace interaction constraints before enabling seccomp enforcement path.
- **SQLite durability ops:** explicitly set and test `synchronous`, checkpoint policy, and WAL growth controls; include operational thresholds.
- **eBPF preflight checks:** fail fast when kernel/BTF/capability prerequisites are missing; surface actionable startup errors.
- **AF_UNIX constraints:** enforce short, absolute socket paths and explicit socket file permissions; validate path length limits.
- **eBPF loss accounting:** record and alert on lost ring/perf-buffer events; treat sustained loss as degraded security visibility.

## General Instructions

- **Prefer simple, minimal solutions.** Do NOT over-engineer. If a straightforward approach works, use it. Ask before adding abstraction layers, summary systems, or architectural flourishes.
- **When I ask for an audit or review, start immediately.** Do NOT ask clarifying questions or propose redesigns. Analyze what exists and report findings.
- **When I say 'fix this bug', fix ONLY that bug.** Do not refactor surrounding code, change formatting, or make tangential improvements. Minimal, surgical changes only.
- **Verify root causes before declaring fixes done.** Add logging to confirm your diagnosis. If your first fix doesn't work, investigate deeper — do not apply surface patches. If 3 attempts fail, stop, analyze, and propose a fundamentally different approach.

## Testing Strategy

Every phase has specific invariant tests (see design doc section 6.4). Tests live in:
- `tests/unit/` — policy eval, attestation, seq-no logic
- `tests/integration/` — live enforcer + agent process end-to-end
- `tests/invariant/` — one test per INV-XX, named to match

Add production hardening tests for:
- JWT claim hardening (`aud`, `typ`, `jti` replay)
- IPC credential binding mismatch
- seccomp arch/ptrace bypass regression
- SQLite WAL checkpoint/durability behavior
- eBPF preflight failure modes and loss-counter thresholds

Run relevant tests after every change. Do not commit code that breaks existing tests.

## Directory Layout

```
agent-edr/
├── CLAUDE.md               # You are here
├── enforcer/               # Go enforcer daemon
│   ├── main.go
│   ├── ipc/                # Transport interface + Unix socket provider
│   ├── policy/             # YAML loader + ordered rule evaluator
│   ├── session/            # Session state + attestation + seq-no
│   ├── events/             # Event schema + SQLite store writer
│   ├── interceptor/        # Interceptor interface + Linux implementations
│   └── ebpf/               # eBPF program sources + loader (Phase 1+)
├── sdk/
│   ├── python/             # Python SDK shim (monkey-patch subprocess, open, socket)
│   └── go/                 # Go SDK shim (Phase 2+)
├── policies/               # Policy YAML files (versioned, hashed)
├── console/                # CLI + HTTP API
├── detector/               # Optional async detector (Phase 4)
├── tests/
│   ├── unit/
│   ├── integration/
│   └── invariant/
└── docs/
    └── plans/
```

## What NOT To Do

- Do not add Electron, MCP servers, or browser automation. This is not Clawdia or agentry.
- Do not add multi-tenant support. Single-host enforcement only (see design doc section 7).
- Do not add container/namespace isolation. Out of scope for MVP.
- Do not add policy hot-reload. Policies load at enforcer start.
- Do not let the probabilistic detector influence verdicts. Ever.
- Do not add cloud dependencies to the enforcement path. Cloud unavailability must not affect enforcement.
