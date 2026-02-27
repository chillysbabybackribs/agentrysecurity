#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENFORCER_DIR="$ROOT_DIR/enforcer"
POLICY_PATH="$ROOT_DIR/policies/exec-allowlist-v1.yaml"

mkdir -p /tmp/go-build /tmp/go-mod

TMP_DIR="$(mktemp -d /tmp/agentedr-observer-XXXXXX)"
SOCKET_PATH="$TMP_DIR/agent-edr.sock"
DB_PATH="$TMP_DIR/events.db"
LOG_PATH="$TMP_DIR/enforcer.log"
SIGNER_GO="$TMP_DIR/signer.go"

RING_PATH="${AGENT_EDR_EBPF_RING_MAP_PATH:-/sys/fs/bpf/agentedr/events_ringbuf}"
PERF_PATH="${AGENT_EDR_EBPF_PERF_MAP_PATH:-/sys/fs/bpf/agentedr/events_perf}"
REQUIRE_ALERT="${AGENT_EDR_REQUIRE_CORRELATION_ALERT:-true}"

if [[ ! -r /sys/fs/bpf ]]; then
  echo "[manual-observer] /sys/fs/bpf is not readable by current user."
  echo "[manual-observer] run this script with sudo on this host:"
  echo "  sudo ./scripts/manual-observer-ringperf.sh"
  exit 2
fi

if [[ ! -e "$RING_PATH" && ! -e "$PERF_PATH" ]]; then
  echo "[manual-observer] no pinned maps found."
  echo "[manual-observer] checked:"
  echo "  ring: $RING_PATH"
  echo "  perf: $PERF_PATH"
  echo "[manual-observer] set AGENT_EDR_EBPF_RING_MAP_PATH / AGENT_EDR_EBPF_PERF_MAP_PATH or run your eBPF loader first."
  exit 2
fi

if ! python3 - <<PY
import os
import socket
path = "$SOCKET_PATH" + ".probe"
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    s.close()
    os.remove(path)
except Exception:
    raise SystemExit(1)
PY
then
  echo "[manual-observer] environment does not permit AF_UNIX bind; run on a normal Linux host."
  exit 2
fi

cleanup() {
  if [[ -n "${ENFORCER_PID:-}" ]]; then
    kill "${ENFORCER_PID}" >/dev/null 2>&1 || true
    wait "${ENFORCER_PID}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

cat >"$SIGNER_GO" <<'EOF'
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
)

func main() {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
	fmt.Printf("PUB_B64=%s\n", base64.StdEncoding.EncodeToString(pub))
}
EOF

eval "$(
  cd "$ENFORCER_DIR" && \
  GOCACHE=/tmp/go-build GOMODCACHE=/tmp/go-mod \
  go run "$SIGNER_GO"
)"

echo "[manual-observer] starting enforcer in ringperf mode"
(
  cd "$ENFORCER_DIR"
  AGENT_EDR_ED25519_PUBKEY_B64="$PUB_B64" \
  AGENT_EDR_SECURE_MODE=true \
  AGENT_EDR_REQUIRE_EBPF=false \
  AGENT_EDR_ENABLE_EBPF_OBSERVER=true \
  AGENT_EDR_EBPF_OBSERVER_MODE=ringperf \
  AGENT_EDR_CORRELATION_PID_ALLOWLIST="$$" \
  AGENT_EDR_EBPF_RING_MAP_PATH="$RING_PATH" \
  AGENT_EDR_EBPF_PERF_MAP_PATH="$PERF_PATH" \
  AGENT_EDR_EBPF_PERF_BUFFER_BYTES="${AGENT_EDR_EBPF_PERF_BUFFER_BYTES:-4096}" \
  GOCACHE=/tmp/go-build GOMODCACHE=/tmp/go-mod \
  go run . \
    -socket "$SOCKET_PATH" \
    -policy "$POLICY_PATH" \
    -events-db "$DB_PATH" \
    -eval-timeout 5ms
) >"$LOG_PATH" 2>&1 &
ENFORCER_PID=$!

for _ in $(seq 1 120); do
  if [[ -S "$SOCKET_PATH" ]]; then
    break
  fi
  if ! kill -0 "$ENFORCER_PID" >/dev/null 2>&1; then
    echo "[manual-observer] enforcer failed to start"
    cat "$LOG_PATH"
    exit 1
  fi
  sleep 0.05
done

if [[ ! -S "$SOCKET_PATH" ]]; then
  echo "[manual-observer] socket did not appear: $SOCKET_PATH"
  cat "$LOG_PATH"
  exit 1
fi

sleep 2

# Generate an unattested kernel event from this shell PID (allowlisted above).
source /etc/profile >/dev/null 2>&1 || true
sleep 1

python3 - <<PY
import sqlite3
db_path = "$DB_PATH"
conn = sqlite3.connect(db_path)
cur = conn.cursor()
rows = cur.execute("""
  SELECT event_id, verdict, rule_id
  FROM events
  WHERE event_type='observer_health'
  ORDER BY id DESC
  LIMIT 5
""").fetchall()
if not rows:
    raise SystemExit("no observer_health rows found")
print("[manual-observer] observer health rows:")
for r in rows:
    print(" ", r)

alerts = cur.execute("""
  SELECT event_id, verdict, rule_id,
         json_extract(payload_json, '$.event.action.kind'),
         json_extract(payload_json, '$.event.action.pid')
  FROM events
  WHERE event_type='security_unattested_process'
  ORDER BY id DESC
  LIMIT 10
""").fetchall()
print("[manual-observer] correlation alerts:")
for a in alerts:
    print(" ", a)

require_alert = "$REQUIRE_ALERT".strip().lower() in ("1", "true", "yes")
if require_alert and not alerts:
    raise SystemExit("no security_unattested_process alerts found")
PY

echo "[manual-observer] PASS"
echo "[manual-observer] logs: $LOG_PATH"
echo "[manual-observer] db:   $DB_PATH"
