# Agent EDR: Architecture Design

**Date:** 2026-02-27
**Status:** Design
**Scope:** Deterministic enforcement at OS boundary for instrumented AI agents

---

## 1. Component Diagram

```
┌─────────────────────────────────────────────────────────────────────────────┐
│  AGENT PROCESS                                                              │
│                                                                             │
│  ┌─────────────┐    ┌──────────────────────────────────────────────────┐   │
│  │  Agent Code │───▶│  SDK / Context Bridge                            │   │
│  │  (LLM loop) │    │  - Signs every syscall intent with session token  │   │
│  └─────────────┘    │  - Injects agent_id, session_id, nonce, seq_no   │   │
│                     │  - Sends pre-call event to Enforcer               │   │
│                     │  - Blocks until Enforcer returns ALLOW/DENY       │   │
│                     └─────────────────┬────────────────────────────────┘   │
└───────────────────────────────────────┼────────────────────────────────────┘
                                        │ IPC (Unix socket / netlink)
                     ┌──────────────────▼────────────────────────────────┐
                     │  ENDPOINT SENSOR / ENFORCER  (local daemon)       │
                     │                                                    │
                     │  ┌──────────────┐   ┌────────────────────────┐   │
                     │  │  eBPF Probes │   │  User-mode Interceptor  │   │
                     │  │  (execve,    │   │  (seccomp-bpf filter,   │   │
                     │  │  open, stat, │   │   ptrace fallback,      │   │
                     │  │  connect,    │   │   LD_PRELOAD shim)      │   │
                     │  │  setuid …)   │   └──────────┬─────────────┘   │
                     │  └──────┬───────┘              │                  │
                     │         └──────────────────────┘                  │
                     │                     │                              │
                     │         ┌───────────▼──────────┐                  │
                     │         │  Policy Engine        │                  │
                     │         │  (deterministic,      │                  │
                     │         │   ordered rule eval)  │                  │
                     │         └───────────┬──────────┘                  │
                     │                     │                              │
                     │         ┌───────────▼──────────┐                  │
                     │         │  Event Store          │◀────────────┐   │
                     │         │  (local append-only   │             │   │
                     │         │   ring + remote sink) │             │   │
                     │         └───────────────────────┘             │   │
                     └────────────────────────────────────────────────┘  │
                                                                          │
                     ┌────────────────────────────────────────────────┐  │
                     │  PROBABILISTIC DETECTOR  (optional, async)     │──┘
                     │  - Consumes event stream (no inline blocking)  │
                     │  - Outputs: triage_score, escalation flags     │
                     │  - Feeds ONLY into Console alert thresholds    │
                     │  - NEVER modifies allow/deny decisions         │
                     └────────────────────────┬───────────────────────┘
                                              │
                     ┌────────────────────────▼───────────────────────┐
                     │  MANAGEMENT CONSOLE                             │
                     │  - Policy authoring + version control          │
                     │  - Alert triage (with detector scores)         │
                     │  - Session/agent capability management         │
                     │  - Tool baseline registry + hash store         │
                     └────────────────────────────────────────────────┘
```

### 1.1 Platform Boundary

- MVP scope: Linux host enforcement.
- IPC in MVP: Unix domain socket (`SOCK_SEQPACKET`).
- Core engine (policy evaluation, session invariants, attestation checks, event schema/store) remains OS-agnostic.
- OS-coupled pieces are isolated:
  - Transport provider (`ipc.Transport`)
  - Enforcement provider (`interceptor.Provider`)
  - Linux-specific implementations use Unix sockets, seccomp-bpf, and eBPF.

### Component Responsibilities

| Component | Role | Latency Budget |
|---|---|---|
| SDK/Context Bridge | Attests every action; injects identity | <1 ms |
| eBPF Probes | Kernel-level observation of execve/open/connect | <0.1 ms |
| User-mode Interceptor | seccomp-bpf + ptrace fallback; pre-call hold | <2 ms |
| Policy Engine | Ordered rule evaluation; ALLOW/DENY/CONFIRM | <5 ms |
| Event Store | Local ring buffer + async remote sink | non-blocking |
| Probabilistic Detector | ML anomaly scoring; async only | no latency SLA |
| Console | Policy management; alert UI | interactive |

---

## 2. Event Schema

Every event is a single JSON object. All fields are required unless marked optional.

### 2.1 Envelope (all events)

```json
{
  "schema_version": "1.0",
  "event_id":       "<uuid-v4>",
  "event_type":     "<see 2.2>",
  "timestamp_ns":   1740614400000000000,
  "host_id":        "<sha256 of machine-id>",
  "agent_id":       "<opaque string, assigned at agent registration>",
  "session_id":     "<uuid-v4, per agent invocation>",
  "seq_no":         42,
  "nonce":          "<base64-16-bytes>",
  "attestation_token": "<JWT signed by agent launcher>",
  "policy_decision": {
    "verdict":      "ALLOW | DENY | CONFIRM | BLOCK_HARD",
    "rule_id":      "<rule that fired>",
    "rule_version": "<policy file hash>",
    "eval_ns":      1200
  },
  "action": { /* see per-type fields below */ }
}
```

**attestation_token** is a short-lived JWT (TTL 60 s) containing:
- `sub`: agent_id
- `sid`: session_id
- `cap_hash`: SHA-256 of the capability ceiling in effect
- `signed by`: agent launcher private key (Ed25519)

**seq_no** is monotonic per session; gaps trigger an immediate BLOCK_HARD.

### 2.2 Action Schemas by Event Type

#### `exec`
```json
{
  "event_type": "exec",
  "action": {
    "pid":        1234,
    "ppid":       1000,
    "exe":        "/usr/bin/python3",
    "exe_sha256": "abc123...",
    "argv":       ["python3", "run.py", "--flag"],
    "env_redacted": ["PATH=/usr/bin", "HOME=/home/dp"],
    "cwd":        "/workspace/project",
    "uid":        1000,
    "gid":        1000
  }
}
```

#### `file_open`
```json
{
  "event_type": "file_open",
  "action": {
    "pid":       1234,
    "path":      "/etc/passwd",
    "path_canonical": "/etc/passwd",
    "flags":     "O_RDONLY",
    "mode":      null,
    "is_secret_path": true
  }
}
```

`is_secret_path` is set by the enforcer if the path matches any configured secret pattern (e.g., `.env`, `*.pem`, `credentials`).

#### `file_write`
```json
{
  "event_type": "file_write",
  "action": {
    "pid":            1234,
    "path":           "/tmp/output.txt",
    "path_canonical": "/tmp/output.txt",
    "in_workspace":   false,
    "bytes_written":  512
  }
}
```

#### `net_connect`
```json
{
  "event_type": "net_connect",
  "action": {
    "pid":          1234,
    "proto":        "tcp",
    "dst_ip":       "93.184.216.34",
    "dst_host":     "example.com",
    "dst_port":     443,
    "src_port":     51234,
    "dns_resolved": true
  }
}
```

#### `net_dns`
```json
{
  "event_type": "net_dns",
  "action": {
    "pid":   1234,
    "query": "malicious.example.com",
    "type":  "A"
  }
}
```

#### `privilege_op`
```json
{
  "event_type": "privilege_op",
  "action": {
    "pid":     1234,
    "op":      "setuid | setgid | ptrace | mount | chroot | cap_set",
    "target":  0,
    "detail":  "setuid(0)"
  }
}
```

#### `tool_invoke`
```json
{
  "event_type":   "tool_invoke",
  "action": {
    "tool_name":  "bash_exec",
    "tool_hash":  "sha256:deadbeef...",
    "schema_hash":"sha256:cafebabe...",
    "args_hash":  "sha256:12345678...",
    "baseline_match": true
  }
}
```

`baseline_match: false` immediately triggers BLOCK_HARD and console alert.

#### `session_start` / `session_end`
```json
{
  "event_type": "session_start",
  "action": {
    "agent_id":      "agent-web-researcher-v2",
    "capabilities":  {
      "network":     false,
      "fs_write":    true,
      "fs_scope":    "/workspace/project",
      "exec_allow":  ["python3", "git"],
      "max_procs":   4
    },
    "cap_hash":      "sha256:...",
    "tool_baseline": [
      { "name": "bash_exec",  "hash": "sha256:deadbeef..." },
      { "name": "file_write", "hash": "sha256:aabbccdd..." }
    ]
  }
}
```

---

## 3. Policy Language

### 3.1 Design Principles

- Policies are YAML files with explicit ordered rules.
- Evaluation is **first-match wins** (like iptables).
- Every rule must have a unique `id` and a `verdict`.
- Verdicts: `ALLOW`, `DENY`, `BLOCK_HARD`, `CONFIRM`.
  - `ALLOW`: proceed.
  - `DENY`: block, log, continue session.
  - `BLOCK_HARD`: block, log, terminate session immediately. No override possible.
  - `CONFIRM`: pause, alert console, require human approval within TTL; timeout → treat as DENY.
- Policies are versioned; hash of the file is stored and checked on load.
- A policy with no matching rule defaults to the `default_verdict` (must be `DENY` in secure mode).
- **Fail-closed**: if the policy engine crashes or returns no verdict within latency budget, the enforcer denies.

### 3.2 Schema

```yaml
policy:
  id:              "<string>"
  version:         "<semver>"
  description:     "<string>"
  default_verdict: DENY          # secure mode: must be DENY
  applies_to:
    agent_id:      "<glob or list>"   # optional; omit = all agents
    session_id:    "<glob>"           # optional
  rules:
    - id:          "<unique string>"
      description: "<human readable>"
      event_types: [<list of event_type values>]
      conditions:  <ConditionNode>    # see 3.3
      verdict:     ALLOW | DENY | BLOCK_HARD | CONFIRM
      tags:        [<strings>]        # for audit/grouping
```

### 3.3 Condition Grammar

```
ConditionNode ::=
    { all: [ConditionNode, ...] }      # logical AND
  | { any: [ConditionNode, ...] }      # logical OR
  | { not: ConditionNode }             # logical NOT
  | Leaf

Leaf ::=
    { field: "<dot.path>", op: <Op>, value: <scalar or list> }

Op ::=
    eq | neq | in | not_in | starts_with | ends_with | contains
  | regex | lt | lte | gt | gte
  | is_true | is_false | is_null | not_null
```

`field` references paths in the event envelope or `action.*`.

### 3.4 Policy Examples

#### Example 1: Allowlist exec + args

```yaml
policy:
  id:              exec-allowlist-v1
  version:         1.0.0
  description:     Only allow specific executables with restricted arg patterns.
  default_verdict: DENY
  applies_to:
    agent_id:      "*"
  rules:
    - id:          allow-python3
      description: Allow python3 with no shell escape args
      event_types: [exec]
      conditions:
        all:
          - { field: "action.exe", op: eq, value: "/usr/bin/python3" }
          - { field: "action.argv", op: not_in, value: ["-c", "--exec"] }
      verdict: ALLOW

    - id:          allow-git-readonly
      description: Allow git fetch/status/log only
      event_types: [exec]
      conditions:
        all:
          - { field: "action.exe", op: eq, value: "/usr/bin/git" }
          - { field: "action.argv[1]", op: in,
              value: ["fetch", "status", "log", "diff", "show"] }
      verdict: ALLOW

    - id:          deny-shell
      description: Hard-block any shell interpreter
      event_types: [exec]
      conditions:
        any:
          - { field: "action.exe", op: in,
              value: ["/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/dash"] }
          - { field: "action.exe", op: ends_with, value: "/sh" }
      verdict: BLOCK_HARD
```

#### Example 2: Deny outbound except allowed domains

```yaml
policy:
  id:              network-egress-v1
  version:         1.0.0
  description:     Restrict outbound network to approved domains only.
  default_verdict: DENY
  applies_to:
    agent_id:      "agent-web-researcher-*"
  rules:
    - id:          allow-approved-domains
      description: Allow HTTPS to approved API endpoints
      event_types: [net_connect]
      conditions:
        all:
          - { field: "action.dst_port", op: eq, value: 443 }
          - { field: "action.proto",    op: eq, value: "tcp" }
          - { field: "action.dst_host", op: in,
              value: [
                "api.openai.com",
                "api.anthropic.com",
                "pypi.org",
                "files.pythonhosted.org"
              ] }
      verdict: ALLOW

    - id:          deny-all-other-outbound
      description: Block all other network connections
      event_types: [net_connect, net_dns]
      conditions:
        not:
          { field: "action.dst_host", op: in,
            value: ["api.openai.com", "api.anthropic.com"] }
      verdict: DENY
```

#### Example 3: Deny secrets read

```yaml
policy:
  id:              secrets-protection-v1
  version:         1.0.0
  description:     Prevent any read of secret files or paths.
  default_verdict: DENY
  applies_to:
    agent_id:      "*"
  rules:
    - id:          deny-secret-path-read
      description: Block reads of paths matching secret patterns
      event_types: [file_open]
      conditions:
        any:
          - { field: "action.is_secret_path",    op: is_true }
          - { field: "action.path",              op: regex,
              value: "(\\.env|\\.pem|\\.key|credentials|secrets|token)" }
          - { field: "action.path_canonical",    op: starts_with,
              value: "/run/secrets/" }
      verdict: BLOCK_HARD

    - id:          allow-workspace-reads
      description: Allow reads within workspace
      event_types: [file_open]
      conditions:
        all:
          - { field: "action.flags",       op: eq,          value: "O_RDONLY" }
          - { field: "action.path_canonical", op: starts_with,
              value: "/workspace/" }
          - { field: "action.is_secret_path", op: is_false }
      verdict: ALLOW
```

#### Example 4: Deny non-workspace writes

```yaml
policy:
  id:              workspace-write-only-v1
  version:         1.0.0
  description:     Writes must stay within the session workspace directory.
  default_verdict: DENY
  applies_to:
    agent_id:      "*"
  rules:
    - id:          deny-write-outside-workspace
      description: Block writes outside /workspace/
      event_types: [file_write]
      conditions:
        not:
          { field: "action.in_workspace", op: is_true }
      verdict: DENY

    - id:          allow-workspace-write
      description: Allow writes within session workspace
      event_types: [file_write]
      conditions:
        { field: "action.in_workspace", op: is_true }
      verdict: ALLOW
```

#### Example 5: "Secrets touched then egress" hard block

This is a **stateful rule** — the only class of rule that requires session-local state. It is evaluated by the enforcer maintaining a per-session flag.

```yaml
policy:
  id:              secrets-then-egress-v1
  version:         1.0.0
  description:     >
    If any secret path was accessed in this session, permanently block
    all outbound network for the remainder of the session.
  default_verdict: DENY
  applies_to:
    agent_id:      "*"
  rules:
    - id:          set-secrets-touched-flag
      description: >
        Mark session state when secret path is touched.
        Does not itself block; the block fires on net_connect.
      event_types: [file_open]
      conditions:
        { field: "action.is_secret_path", op: is_true }
      verdict: ALLOW
      side_effect:
        set_session_flag: "secrets_touched"

    - id:          block-egress-after-secret-touch
      description: Hard-block any network if secrets were touched this session
      event_types: [net_connect, net_dns]
      conditions:
        { field: "session.flags.secrets_touched", op: is_true }
      verdict: BLOCK_HARD
```

**Implementation note:** `set_session_flag` is a side-effect evaluated atomically with the verdict. The session state is stored in the enforcer's in-memory map keyed by session_id. It is append-only and never cleared for the session lifetime.

---

## 4. Latency Budget

The critical path is: agent syscall intent → SDK sign → IPC to enforcer → policy eval → verdict → agent unblocks.

```
┌─────────────────────────────────────────────────────────────┐
│  FAST PATH  (mandatory, synchronous, always local)          │
│                                                             │
│  SDK sign + nonce generation       <1 ms                   │
│  IPC to enforcer (Unix socket)     <0.5 ms                 │
│  Identity verification (JWT)       <0.5 ms                 │
│  Seq-no gap check                  <0.1 ms                 │
│  Cap ceiling pre-check             <0.1 ms                 │
│  Policy rule evaluation            <3 ms   (P99 target)    │
│  Verdict return to SDK             <0.5 ms                 │
│  ─────────────────────────────────────────────             │
│  Total P99 fast-path budget:       <5 ms                   │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│  ASYNC PATH  (non-blocking, best-effort)                    │
│                                                             │
│  Event write to local ring buffer  <0.1 ms (non-blocking)  │
│  Flush to remote event store       <500 ms (batched)       │
│  Probabilistic detector scoring    no SLA                   │
│  Console alert delivery            <5 s                     │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│  CONFIRM PATH  (human-in-the-loop)                          │
│                                                             │
│  Console alert shown               <2 s after detection     │
│  Human response timeout            configurable (default 30s)│
│  Timeout verdict                   DENY                     │
└─────────────────────────────────────────────────────────────┘
```

### Cloud Dependency

The system is explicitly designed to function with **zero cloud connectivity**:

- Policy engine is entirely local.
- Event store has a local ring buffer (configurable size, default 100 MB).
- If remote sink is unavailable, events accumulate locally; remote flush resumes on reconnect.
- Probabilistic detector is optional and async; its unavailability does not affect enforcement.
- Console can operate in local mode (localhost UI).

**Cloud unavailability → enforcement continues unchanged.**

---

## 5. Security Invariants

These must always hold. Any code path that violates them is a bug.

```
INV-01  Fail-closed
        If the policy engine returns no verdict within the latency budget,
        or if it crashes, or if the IPC connection is broken,
        the enforcer defaults to DENY for all subsequent actions.

INV-02  No enforcement bypass
        An agent cannot call any OS primitive (exec, open, connect,
        privilege op) that is not first intercepted by the enforcer.
        There is no "trusted" agent path that skips policy evaluation.

INV-03  BLOCK_HARD is terminal
        Once a BLOCK_HARD verdict is issued for a session,
        the session is terminated. No subsequent action in that session
        can receive ALLOW. The session_id is tombstoned in the enforcer.

INV-04  Attestation is non-negotiable
        Any action arriving without a valid, unexpired attestation_token
        that binds to the correct agent_id, session_id, and cap_hash
        receives BLOCK_HARD immediately.

INV-05  Seq-no monotonicity
        Events must arrive with strictly increasing seq_no per session.
        Any gap, replay, or out-of-order event triggers BLOCK_HARD.

INV-06  Secrets-then-egress is permanent
        Once session.flags.secrets_touched is set, it cannot be cleared
        for the lifetime of the session. All outbound network is denied
        for that session regardless of any other policy.

INV-07  Tool baseline immutability
        The tool baseline established at session_start cannot be modified
        during a session. Any tool_invoke with baseline_match: false
        triggers BLOCK_HARD.

INV-08  Probabilistic detector has no enforcement authority
        The detector's output (triage scores, escalation flags) is
        consumed only by the console. It cannot modify, override, or
        delay any policy verdict.

INV-09  Policy is the only source of truth
        Verdicts are produced solely by ordered rule evaluation against
        the loaded policy version. No other component (detector, console,
        remote API) can inject, modify, or override verdicts inline.

INV-10  Event log is append-only
        Events written to the store cannot be modified or deleted by
        any component other than an explicit retention policy applied
        by a privileged operator outside the agent runtime.
```

---

## 6. MVP Plan

### 6.1 Scope

No kernel driver. Use eBPF (read-only observation) + seccomp-bpf (syscall filtering) + user-mode interceptor (SDK shim). This covers the critical enforcement surface without requiring a kernel module.

### 6.2 Stack Choices

| Layer | Technology |
|---|---|
| eBPF probes | `libbpf` + CO-RE; programs loaded by enforcer daemon |
| Syscall interception | `seccomp-bpf` TRAP mode → SIGSYS handler in enforcer |
| SDK shim | Python: `ctypes` + `os` module monkey-patch; Go: syscall wrappers |
| IPC | Unix domain socket (SOCK_SEQPACKET for ordered delivery) |
| Policy engine | Pure Python or Go; no external deps |
| Event store | Local: `sqlite` append-only WAL; Remote: NDJSON over HTTPS |
| Attestation | `python-jose` / Go `golang-jwt/jwt` for Ed25519 JWT |
| Console | Minimal: CLI + JSON over HTTP; stretch: web UI |

### 6.3 Implementation Phases

#### Phase 0: Core enforcement loop (no eBPF)
- Enforcer daemon + Unix socket IPC
- SDK shim for Python (monkey-patch `subprocess`, `open`, `socket`)
- Policy engine: load YAML, evaluate ordered rules, return verdict
- Capability ceiling: checked at session_start, validated on every event
- Attestation: JWT sign/verify with Ed25519
- Seq-no tracking
- Event store: SQLite WAL
- **Tests:** unit tests for policy eval; integration test: agent Python process, enforcer blocks denied exec

#### Phase 1: eBPF observation layer
- Load eBPF programs on `sys_enter_execve`, `sys_enter_openat`, `sys_enter_connect`
- eBPF → perf ring buffer → enforcer reads events
- Correlation: match eBPF PID+tid with SDK-attested events; flag any eBPF event with no corresponding SDK event (unattested process in agent PID namespace)
- **Tests:** spawn unattested subprocess from agent; verify eBPF detects it; enforcer issues BLOCK_HARD

#### Phase 2: seccomp-bpf enforcement
- Agent process is launched with seccomp-bpf filter in TRAP mode for: `execve`, `openat`, `connect`, `setuid`, `setgid`, `ptrace`
- SIGSYS caught by enforcer trampoline → synchronous policy eval → ALLOW (returns from syscall) or DENY (injects EPERM)
- This replaces the SDK monkey-patch as the hard enforcement layer; SDK becomes the context/attestation layer
- **Tests:** attempt exec without SDK token; verify EPERM returned; verify BLOCK_HARD event logged

#### Phase 3: Stateful rules + tool integrity
- Session-local flag store (in-memory map in enforcer)
- `set_session_flag` side-effects
- `secrets_touched → egress BLOCK_HARD` rule (INV-06)
- Tool baseline: hash at session_start, verify on every tool_invoke
- **Tests:** touch `.env` file then attempt `net_connect`; verify BLOCK_HARD; attempt tool_invoke with modified hash; verify BLOCK_HARD

#### Phase 4: Probabilistic detector (optional)
- Async consumer of event stream
- Simple baseline: isolation forest on (event_type, rate, sequence) features
- Outputs `triage_score` appended to event records in store
- Console reads scores for alert thresholds
- **Tests:** replay known-benign session; verify no false positives above threshold; replay adversarial session; verify elevated score

### 6.4 Test Matrix

| Test | Invariant | Phase |
|---|---|---|
| Agent exec blocked non-allowlist binary | INV-02 | 0 |
| No attestation token → BLOCK_HARD | INV-04 | 0 |
| Seq-no replay → BLOCK_HARD | INV-05 | 0 |
| Policy engine crash → all deny | INV-01 | 0 |
| Unattested subprocess via eBPF | INV-02 | 1 |
| seccomp blocks exec without SDK | INV-02 | 2 |
| secrets_touched + net_connect → BLOCK_HARD | INV-06 | 3 |
| Tool hash mismatch → BLOCK_HARD | INV-07 | 3 |
| BLOCK_HARD session → subsequent ALLOW rejected | INV-03 | 3 |
| Detector score does not change verdict | INV-08 | 4 |
| Write to non-workspace path → DENY | INV-02 | 0 |
| Policy file hash mismatch → refuse load | INV-09 | 0 |

### 6.5 Production Hardening Backlog (Mandatory Before GA)

These items are not optional polish; they are required controls for production security posture.

1. JWT validation hardening
- Enforce issuer/audience/token-type constraints and replay ID (`jti`) handling.
- Keep algorithm verification strict (`EdDSA` only) and reject ambiguous token forms.

2. Unix socket peer identity binding
- Bind requests to kernel-provided peer credentials (`SO_PEERCRED`/`SCM_CREDENTIALS`).
- Do not rely only on JSON fields (`agent_id`, `session_id`) for process identity.

3. seccomp safety constraints
- Enforce explicit architecture checks in seccomp filters.
- Validate ptrace interaction constraints to avoid bypass classes before Phase 2 rollout.
- Keep fail-closed behavior when seccomp setup fails.

4. SQLite WAL operational controls
- Set explicit durability/latency tradeoffs (`PRAGMA synchronous`, checkpoint cadence).
- Add WAL growth limits and checkpoint monitoring to prevent unbounded file growth.

5. eBPF preflight and capability gating
- Preflight kernel/BTF/capability requirements at startup.
- Refuse degraded startup modes that silently disable expected observation coverage.

6. Event-loss accounting for kernel streams
- Track dropped perf/ring-buffer events and emit health events/alerts.
- Define thresholds that mark coverage degraded and require operator action.

7. AF_UNIX path and permission hardening
- Enforce absolute, bounded-length socket paths and secure parent dir permissions.
- Reject unsafe socket locations during startup validation.

### 6.6 Directory Layout

```
agent-edr/
├── enforcer/               # enforcer daemon
│   ├── main.go
│   ├── ipc/                # Unix socket server
│   ├── policy/             # policy loader + evaluator
│   ├── session/            # session state + attestation
│   ├── events/             # event schema + store writer
│   └── ebpf/               # eBPF program sources + loader
├── sdk/
│   ├── python/             # Python SDK shim
│   └── go/                 # Go SDK shim
├── policies/               # policy YAML files (versioned)
├── console/                # CLI + HTTP API
├── detector/               # optional async detector
├── tests/
│   ├── unit/
│   ├── integration/        # live enforcer + agent process
│   └── invariant/          # invariant-specific tests
└── docs/
    └── plans/
        └── 2026-02-27-agent-edr-design.md
```

---

## 7. What Is Explicitly Out of Scope (MVP)

- Kernel module / LSM hooks (post-MVP)
- Container/namespace isolation (enforcer assumes single-host; multi-tenant is post-MVP)
- Policy hot-reload without enforcer restart (post-MVP; adds complexity to INV-09 verification)
- Remote attestation via TPM (post-MVP)
- Multi-agent correlation across hosts (post-MVP)
- Probabilistic detector training pipeline (post-MVP; Phase 4 uses simple unsupervised baseline)
