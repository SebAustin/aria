#!/usr/bin/env bash
# One-command local demo: ARIA agent API + Streamlit UI, offline mock mode.
# Usage:  ./scripts/run_demo.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PY="${PYTHON:-python3}"
if [ -x ".venv/bin/python" ]; then PY=".venv/bin/python"; fi

export ARIA_USE_MOCK="${ARIA_USE_MOCK:-true}"

echo "▶ Generating demo data (idempotent)…"
"$PY" scripts/gen_demo_data.py >/dev/null

echo "▶ Starting ARIA agent API on :8000 …"
( cd aria-agent && "$ROOT/$PY" -m uvicorn main:app --port 8000 ) &
API_PID=$!

cleanup() { echo; echo "▶ Stopping…"; kill "$API_PID" "${UI_PID:-}" 2>/dev/null || true; }
trap cleanup EXIT INT TERM

# wait for health
for _ in $(seq 1 20); do
  if curl -sf http://localhost:8000/health >/dev/null 2>&1; then break; fi
  sleep 0.5
done
echo "  agent: $(curl -s http://localhost:8000/health)"

echo "▶ Starting Streamlit UI on :8501 …  (Ctrl-C to stop)"
ARIA_API_URL=http://localhost:8000 "$PY" -m streamlit run ui/app.py \
  --server.port 8501 --server.headless true &
UI_PID=$!

wait "$UI_PID"
