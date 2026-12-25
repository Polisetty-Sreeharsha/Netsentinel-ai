#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR"

if [[ -x "$REPO_DIR/.venv/bin/python" ]]; then
  PY="$REPO_DIR/.venv/bin/python"
else
  PY="$(command -v python3 || command -v python)"
fi

HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8000}"
LOG_DIR="${LOG_DIR:-/tmp/netsentinel_demo}"
mkdir -p "$LOG_DIR"

if ! "$PY" -c 'import socket, sys; s = socket.socket(); rc = s.connect_ex((sys.argv[1], int(sys.argv[2]))); s.close(); sys.exit(0 if rc != 0 else 1)' "$HOST" "$PORT"; then
  echo "ERROR: $HOST:$PORT is already in use. Stop the other server or run: PORT=8001 ./scripts/run_demo.sh" >&2
  exit 1
fi

PIDS=()
CLEANED=0
cleanup() {
  if [[ "$CLEANED" -eq 1 ]]; then
    return
  fi
  CLEANED=1
  echo ""
  echo "Stopping NetSentinel demo processes..."
  for pid in "${PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
  wait "${PIDS[@]}" 2>/dev/null || true
  echo "All demo processes stopped."
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

start_bg() {
  local name="$1"
  shift
  "$@" >"$LOG_DIR/${name}.log" 2>&1 &
  PIDS+=("$!")
  echo "  started $name (pid=$!, log=$LOG_DIR/${name}.log)"
}

echo "Starting NetSentinel AI live stack from $REPO_DIR ..."
start_bg log_collector  "$PY" -m collectors.log_collector --interval 1.0
start_bg probe_runner   "$PY" -m collectors.probe_runner --interval 5.0
start_bg counter_poller "$PY" -m collectors.counter_poller --interval 5.0
start_bg inference      "$PY" -m engine.inference --interval 5.0 --window-s 15 --step-s 5 --resolve-streak 2
start_bg api            "$PY" -m uvicorn api.app:app --host "$HOST" --port "$PORT"

sleep 2
for pid in "${PIDS[@]}"; do
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "ERROR: A demo process exited early (pid=$pid). Recent logs:" >&2
    tail -n 20 "$LOG_DIR"/*.log >&2 || true
    exit 1
  fi
done

echo ""
echo "Dashboard ready: http://$HOST:$PORT"
echo "Logs: tail -f $LOG_DIR/inference.log $LOG_DIR/probe_runner.log"
echo "Press Ctrl+C here to stop all processes."

wait -n "${PIDS[@]}"
