#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENFORCER_DIR="$ROOT_DIR/enforcer"

mkdir -p /tmp/go-build /tmp/go-mod

echo "[phase0-smoke] root: $ROOT_DIR"
echo "[phase0-smoke] running focused invariant checks..."
(
  cd "$ENFORCER_DIR"
  GOCACHE=/tmp/go-build GOMODCACHE=/tmp/go-mod \
    go test -v ./session -run 'TestInv04_NoAttestationMeansBlockHard|TestInv05_SeqReplayMeansBlockHard|TestInv03_BlockHardIsTerminal'
)

echo "[phase0-smoke] running policy/workspace check..."
(
  cd "$ENFORCER_DIR"
  GOCACHE=/tmp/go-build GOMODCACHE=/tmp/go-mod \
    go test -v ./policy -run 'TestFileWriteOutsideWorkspaceIsDenied'
)

echo "[phase0-smoke] running end-to-end SDK -> enforcer flow..."
(
  cd "$ENFORCER_DIR"
  GOCACHE=/tmp/go-build GOMODCACHE=/tmp/go-mod \
    go test -v ./integration -run TestPhase0_E2E_PythonSDKToEnforcer
)

echo "[phase0-smoke] PASS"

