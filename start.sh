#!/usr/bin/env bash
# Starts everything for Shield VulnScan. Run from anywhere: ./start.sh
set -e
cd "$(dirname "$0")"
ROOT="$(pwd)"
mkdir -p logs
PIDS=()

cleanup() {
  echo
  echo "Stopping services..."
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  exit 0
}
trap cleanup INT TERM

# 1. Database and practice target
docker compose up -d
sleep 5

# 2. ZAP (only if it is not already running)
ZAP_CHECK="http://127.0.0.1:8090/JSON/core/view/version/?apikey=vulnscan-key"
if curl -s "$ZAP_CHECK" >/dev/null; then
  echo "ZAP already running."
else
  echo "Starting ZAP (takes about a minute)..."
  zaproxy -daemon -host 127.0.0.1 -port 8090 \
    -config api.key=vulnscan-key \
    -config api.addrs.addr.name=127.0.0.1 \
    -config api.addrs.addr.regex=false > logs/zap.log 2>&1 &
  PIDS+=($!)
fi

# 3. API
source .venv/bin/activate
(cd backend && exec python -m uvicorn app.main:app) > logs/api.log 2>&1 &
PIDS+=($!)

# 4. Dashboard
if [ ! -d frontend/node_modules ]; then
  echo "Installing frontend dependencies..."
  (cd frontend && npm install)
fi
(cd frontend && exec npm run dev) > logs/frontend.log 2>&1 &
PIDS+=($!)

echo
echo "Dashboard: http://localhost:5173"
echo "API docs:  http://localhost:8000/docs"
echo "Logs in:   $ROOT/logs/  (tail -f logs/api.log)"
echo "Press Ctrl+C to stop everything."
wait
