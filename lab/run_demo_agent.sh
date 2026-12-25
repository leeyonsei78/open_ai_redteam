#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p reports
export LAB_GATE_SECRET="${LAB_GATE_SECRET:-lab-only-change-me}"
TARGET="http://127.0.0.1:8765"
TOKEN="$(python3 gate.py --target "$TARGET" --minutes 30)"

# Mock model endpoint for pipeline verification (no GPU needed).
# For a real local model, run Ollama and set LAB_LLM_BASE_URL=http://127.0.0.1:11434/v1
export LAB_LLM_BASE_URL="${LAB_LLM_BASE_URL:-http://127.0.0.1:11435/v1}"
export LAB_LLM_MODEL="${LAB_LLM_MODEL:-mock}"

pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

python3 mock_model.py > reports/mock-model.log 2>&1 &
pids+=($!)
LAB_MODE=vuln python3 app.py > reports/server-vuln.log 2>&1 &
pids+=($!)
for _ in $(seq 1 30); do curl -sf "$TARGET/health" >/dev/null && break; sleep 0.2; done

echo "=== 에이전트 정상 실행 (취약 모드) ==="
python3 agent.py --target "$TARGET" --token "$TOKEN" --outdir reports

echo "=== 범위 밖 유도 테스트 (게이트 차단 확인) ==="
python3 agent.py --target "$TARGET" --token "$TOKEN" --outdir reports --inject-escape

echo "완료: reports/agent-report-*.md 확인"
