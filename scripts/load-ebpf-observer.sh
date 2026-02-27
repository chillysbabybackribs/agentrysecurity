#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENFORCER_DIR="$ROOT_DIR/enforcer"

SRC="$ENFORCER_DIR/ebpf/programs/observer.bpf.c"
OBJ="$ENFORCER_DIR/ebpf/programs/observer.bpf.o"

if ! command -v clang >/dev/null 2>&1; then
  echo "[load-ebpf-observer] clang is required to compile $SRC"
  exit 1
fi

if [[ ! -f /usr/include/bpf/bpf_helpers.h ]]; then
  echo "[load-ebpf-observer] missing /usr/include/bpf/bpf_helpers.h"
  echo "[load-ebpf-observer] install prerequisites:"
  echo "  sudo apt-get update && sudo apt-get install -y libbpf-dev"
  exit 1
fi

if [[ $EUID -ne 0 ]]; then
  echo "[load-ebpf-observer] run as root (sudo) to load/attach eBPF programs"
  exit 1
fi

echo "[load-ebpf-observer] compiling eBPF object"
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c "$SRC" -o "$OBJ"

echo "[load-ebpf-observer] loading and attaching observer programs"
mkdir -p /tmp/go-build /tmp/go-mod
(
  cd "$ENFORCER_DIR"
  GOCACHE=/tmp/go-build GOMODCACHE=/tmp/go-mod \
    go run ./cmd/loadobserver -obj "$OBJ" -pin-root /sys/fs/bpf/agentedr
)
