#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export LAB_GATE_SECRET="${LAB_GATE_SECRET:-lab-only-change-me}"
TARGET="http://127.0.0.1:8765"
TOKEN="$(python3 gate.py --target "$TARGET" --minutes 30)"

run_mode() {
  local mode="$1"
  LAB_MODE="$mode" python3 app.py > "reports/server-${mode}.log" 2>&1 &
  local pid=$!
  trap 'kill "$pid" 2>/dev/null || true' RETURN
  for _ in $(seq 1 30); do
    curl -sf "$TARGET/health" >/dev/null && break
    sleep 0.2
  done
  echo "=== mode: $mode ==="
  python3 checker.py --target "$TARGET" --token "$TOKEN" --outdir reports
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  trap - RETURN
}

mkdir -p reports
run_mode vuln
run_mode patched
echo "완료: reports/ 보고서 확인"
