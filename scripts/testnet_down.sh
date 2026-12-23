#!/usr/bin/env bash
# Stop and optionally wipe the local private Meridian (MRD) testnet.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NET_DIR="${ROOT_DIR}/testnet_data"

for i in 1 2 3; do
  PID_FILE="$NET_DIR/node${i}.pid"
  if [[ -f "$PID_FILE" ]]; then
    PID=$(cat "$PID_FILE")
    if kill -0 "$PID" 2>/dev/null; then
      echo "[Meridian] Stopping Node ${i} (PID ${PID})..."
      kill "$PID" || true
    fi
    rm -f "$PID_FILE"
  fi
done

if [[ "${1:-}" == "--wipe" ]]; then
  echo "[Meridian] Wiping $NET_DIR for a clean-from-scratch rebuild..."
  rm -rf "$NET_DIR"
fi

echo "[Meridian] Private testnet stopped."
