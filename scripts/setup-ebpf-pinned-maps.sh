#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENFORCER_DIR="$ROOT_DIR/enforcer"

PIN_ROOT="${AGENT_EDR_EBPF_PIN_ROOT:-/sys/fs/bpf/agentedr}"
RING_NAME="${AGENT_EDR_EBPF_RING_MAP_NAME:-events_ringbuf}"
PERF_NAME="${AGENT_EDR_EBPF_PERF_MAP_NAME:-events_perf}"
RING_ENTRIES="${AGENT_EDR_EBPF_RING_ENTRIES:-1048576}"

mkdir -p /tmp/go-build /tmp/go-mod

echo "[setup-ebpf-maps] creating pinned maps under $PIN_ROOT"
(
  cd "$ENFORCER_DIR"
  GOCACHE=/tmp/go-build GOMODCACHE=/tmp/go-mod \
  go run ./cmd/pinmaps \
    -pin-root "$PIN_ROOT" \
    -ring-name "$RING_NAME" \
    -perf-name "$PERF_NAME" \
    -ring-entries "$RING_ENTRIES" \
    -force
)

echo "[setup-ebpf-maps] done"
echo "[setup-ebpf-maps] ring: $PIN_ROOT/$RING_NAME"
echo "[setup-ebpf-maps] perf: $PIN_ROOT/$PERF_NAME"
