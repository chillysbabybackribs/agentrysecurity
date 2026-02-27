#!/usr/bin/env bash
set -euo pipefail

echo "[fix-and-gate] Starting automated test-and-fix run..."

if ! command -v claude >/dev/null 2>&1; then
  echo "[fix-and-gate] Error: 'claude' CLI is not installed or not on PATH." >&2
  exit 127
fi

if ! claude -p "Run all test suites. For each failure, diagnose the root cause and fix it. Re-run until all tests pass. Do not refactor or change anything beyond what's needed to fix failures." \
  --allowedTools "Read,Edit,Write,Bash,Grep" \
  --max-turns 50; then
  status=$?
  echo "[fix-and-gate] Failed (exit code ${status})." >&2
  exit "${status}"
fi

echo "[fix-and-gate] Completed successfully."
