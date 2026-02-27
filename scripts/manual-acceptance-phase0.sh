#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENFORCER_DIR="$ROOT_DIR/enforcer"
SDK_DIR="$ROOT_DIR/sdk/python"
POLICY_PATH="$ROOT_DIR/policies/exec-allowlist-v1.yaml"

mkdir -p /tmp/go-build /tmp/go-mod

TMP_DIR="$(mktemp -d /tmp/agentedr-manual-XXXXXX)"
SOCKET_PATH="$TMP_DIR/agent-edr.sock"
DB_PATH="$TMP_DIR/events.db"
LOG_PATH="$TMP_DIR/enforcer.log"
SIGNER_GO="$TMP_DIR/signer.go"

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
  echo "[manual-phase0] environment does not permit AF_UNIX bind; run this script on a normal Linux host."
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
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	SID string `json:"sid"`
	jwt.RegisteredClaims
}

func main() {
	if len(os.Args) < 2 {
		fatal("usage: signer.go <keygen|sign>")
	}
	switch os.Args[1] {
	case "keygen":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fatal(err.Error())
		}
		fmt.Printf("PUB_B64=%s\n", base64.StdEncoding.EncodeToString(pub))
		fmt.Printf("PRIV_B64=%s\n", base64.StdEncoding.EncodeToString(priv))
	case "sign":
		privB64 := mustEnv("PRIV_B64")
		sub := mustEnv("SUB")
		sid := mustEnv("SID")
		jti := mustEnv("JTI")
		ttlSec := 60
		if raw := os.Getenv("TTL_SEC"); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil {
				fatal("invalid TTL_SEC")
			}
			ttlSec = v
		}
		privRaw, err := base64.StdEncoding.DecodeString(privB64)
		if err != nil {
			fatal("decode PRIV_B64: " + err.Error())
		}
		if len(privRaw) != ed25519.PrivateKeySize {
			fatal("invalid private key length")
		}
		claims := Claims{
			SID: sid,
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:   sub,
				Audience:  jwt.ClaimStrings{"agentedr-enforcer"},
				ID:        jti,
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Duration(ttlSec) * time.Second)),
				IssuedAt:  jwt.NewNumericDate(time.Now()),
			},
		}
		token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
		token.Header["typ"] = "at+jwt"
		signed, err := token.SignedString(ed25519.PrivateKey(privRaw))
		if err != nil {
			fatal("sign token: " + err.Error())
		}
		fmt.Print(signed)
	default:
		fatal("unknown command")
	}
}

func mustEnv(key string) string {
	v := os.Getenv(key)
	if v == "" {
		fatal("missing env: " + key)
	}
	return v
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}
EOF

eval "$(
  cd "$ENFORCER_DIR" && \
  GOCACHE=/tmp/go-build GOMODCACHE=/tmp/go-mod \
  go run "$SIGNER_GO" keygen
)"

echo "[manual-phase0] starting enforcer"
(
  cd "$ENFORCER_DIR"
  AGENT_EDR_ED25519_PUBKEY_B64="$PUB_B64" \
  AGENT_EDR_SECURE_MODE=true \
  AGENT_EDR_REQUIRE_EBPF=false \
  GOCACHE=/tmp/go-build GOMODCACHE=/tmp/go-mod \
  go run . \
    -socket "$SOCKET_PATH" \
    -policy "$POLICY_PATH" \
    -events-db "$DB_PATH" \
    -eval-timeout 5ms
) >"$LOG_PATH" 2>&1 &
ENFORCER_PID=$!

for _ in $(seq 1 100); do
  if [[ -S "$SOCKET_PATH" ]]; then
    break
  fi
  if ! kill -0 "$ENFORCER_PID" >/dev/null 2>&1; then
    echo "[manual-phase0] enforcer failed to start"
    cat "$LOG_PATH"
    exit 1
  fi
  sleep 0.05
done

if [[ ! -S "$SOCKET_PATH" ]]; then
  echo "[manual-phase0] socket did not appear: $SOCKET_PATH"
  cat "$LOG_PATH"
  exit 1
fi

sign_token() {
  local sub="$1"
  local sid="$2"
  local jti="$3"
  cd "$ENFORCER_DIR"
  PRIV_B64="$PRIV_B64" SUB="$sub" SID="$sid" JTI="$jti" \
    GOCACHE=/tmp/go-build GOMODCACHE=/tmp/go-mod \
    go run "$SIGNER_GO" sign
}

send_and_assert() {
  local event_json="$1"
  local expected_verdict="$2"
  local expected_rule="$3"
  SDK_PATH="$SDK_DIR" SOCKET_PATH="$SOCKET_PATH" EVENT_JSON="$event_json" \
  EXPECTED_VERDICT="$expected_verdict" EXPECTED_RULE="$expected_rule" \
  python3 - <<'PY'
import json
import os
import sys

sys.path.insert(0, os.environ["SDK_PATH"])
from agent_edr import EnforcerClient

event = json.loads(os.environ["EVENT_JSON"])
decision = EnforcerClient(socket_path=os.environ["SOCKET_PATH"]).authorize(event)

print(f"[manual-phase0] {event['event_id']} -> {decision.verdict} ({decision.rule_id})")
if decision.verdict != os.environ["EXPECTED_VERDICT"]:
    raise SystemExit(f"verdict mismatch for {event['event_id']}: got {decision.verdict} want {os.environ['EXPECTED_VERDICT']}")
if decision.rule_id != os.environ["EXPECTED_RULE"]:
    raise SystemExit(f"rule mismatch for {event['event_id']}: got {decision.rule_id} want {os.environ['EXPECTED_RULE']}")
PY
}

ts_ns() {
  date +%s%N
}

TOKEN_A1_S1_1="$(sign_token "agent-1" "session-1" "jti-a1-s1-1")"
TOKEN_A1_S1_2="$(sign_token "agent-1" "session-1" "jti-a1-s1-2")"
TOKEN_A1_S1_3="$(sign_token "agent-1" "session-1" "jti-a1-s1-3")"
TOKEN_A3_S3_1="$(sign_token "agent-3" "session-3" "jti-a3-s3-1")"
TOKEN_A3_S3_2="$(sign_token "agent-3" "session-3" "jti-a3-s3-2")"
TOKEN_A4_S4_1="$(sign_token "agent-4" "session-4" "jti-a4-s4-1")"
TOKEN_A4_S4_2="$(sign_token "agent-4" "session-4" "jti-a4-s4-2")"

send_and_assert "$(cat <<EOF
{"schema_version":"1.0","event_id":"m-allow","event_type":"exec","timestamp_ns":$(ts_ns),"agent_id":"agent-1","session_id":"session-1","seq_no":1,"nonce":"n-1","attestation_token":"$TOKEN_A1_S1_1","action":{"exe":"/usr/bin/python3","argv":["python3","main.py"]}}
EOF
)" "ALLOW" "allow-python3"

send_and_assert "$(cat <<EOF
{"schema_version":"1.0","event_id":"m-deny","event_type":"exec","timestamp_ns":$(ts_ns),"agent_id":"agent-1","session_id":"session-1","seq_no":2,"nonce":"n-2","attestation_token":"$TOKEN_A1_S1_2","action":{"exe":"/usr/bin/wget","argv":["wget","https://example.com"]}}
EOF
)" "DENY" "default"

send_and_assert "$(cat <<EOF
{"schema_version":"1.0","event_id":"m-write-deny","event_type":"file_write","timestamp_ns":$(ts_ns),"agent_id":"agent-1","session_id":"session-1","seq_no":3,"nonce":"n-3","attestation_token":"$TOKEN_A1_S1_3","action":{"path":"/tmp/exfil.txt","in_workspace":false,"bytes_written":128}}
EOF
)" "DENY" "deny-file-write-outside-workspace"

send_and_assert "$(cat <<EOF
{"schema_version":"1.0","event_id":"m-session-start","event_type":"session_start","timestamp_ns":$(ts_ns),"agent_id":"agent-3","session_id":"session-3","seq_no":1,"nonce":"n-4","attestation_token":"$TOKEN_A3_S3_1","action":{"capabilities":{"network":false,"fs_write":true,"fs_scope":"/workspace/project"}}}
EOF
)" "ALLOW" "allow-session-start"

send_and_assert "$(cat <<EOF
{"schema_version":"1.0","event_id":"m-net-deny","event_type":"net_connect","timestamp_ns":$(ts_ns),"agent_id":"agent-3","session_id":"session-3","seq_no":2,"nonce":"n-5","attestation_token":"$TOKEN_A3_S3_2","action":{"dst_host":"example.com","dst_port":443}}
EOF
)" "DENY" "cap-network-disabled"

send_and_assert "$(cat <<EOF
{"schema_version":"1.0","event_id":"m-session-start-exec","event_type":"session_start","timestamp_ns":$(ts_ns),"agent_id":"agent-4","session_id":"session-4","seq_no":1,"nonce":"n-6","attestation_token":"$TOKEN_A4_S4_1","action":{"capabilities":{"network":true,"fs_write":true,"fs_scope":"/workspace/project","exec_allow":["/usr/bin/python3"]}}}
EOF
)" "ALLOW" "allow-session-start"

send_and_assert "$(cat <<EOF
{"schema_version":"1.0","event_id":"m-exec-cap-deny","event_type":"exec","timestamp_ns":$(ts_ns),"agent_id":"agent-4","session_id":"session-4","seq_no":2,"nonce":"n-7","attestation_token":"$TOKEN_A4_S4_2","action":{"exe":"/usr/bin/git","argv":["git","status"]}}
EOF
)" "DENY" "cap-exec-not-allowed"

send_and_assert "$(cat <<EOF
{"schema_version":"1.0","event_id":"m-block-missing-token","event_type":"exec","timestamp_ns":$(ts_ns),"agent_id":"agent-2","session_id":"session-2","seq_no":1,"nonce":"n-8","action":{"exe":"/usr/bin/python3","argv":["python3","main.py"]}}
EOF
)" "BLOCK_HARD" "missing-attestation"

python3 - <<PY
import sqlite3
db_path = "$DB_PATH"
expected = {
    "m-allow": ("ALLOW", "allow-python3"),
    "m-deny": ("DENY", "default"),
    "m-write-deny": ("DENY", "deny-file-write-outside-workspace"),
    "m-session-start": ("ALLOW", "allow-session-start"),
    "m-net-deny": ("DENY", "cap-network-disabled"),
    "m-session-start-exec": ("ALLOW", "allow-session-start"),
    "m-exec-cap-deny": ("DENY", "cap-exec-not-allowed"),
    "m-block-missing-token": ("BLOCK_HARD", "missing-attestation"),
}
conn = sqlite3.connect(db_path)
cur = conn.cursor()
for event_id, (want_verdict, want_rule) in expected.items():
    row = cur.execute("SELECT verdict, rule_id FROM events WHERE event_id = ?", (event_id,)).fetchone()
    if not row:
        raise SystemExit(f"missing DB row for {event_id}")
    if row[0] != want_verdict or row[1] != want_rule:
        raise SystemExit(f"DB mismatch for {event_id}: got {row} want {(want_verdict, want_rule)}")
print("[manual-phase0] sqlite verification passed")
PY

echo "[manual-phase0] PASS"
echo "[manual-phase0] logs: $LOG_PATH"
echo "[manual-phase0] db:   $DB_PATH"
