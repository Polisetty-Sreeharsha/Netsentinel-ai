#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BRIDGE="br-svc"

if [ -f "$ROOT_DIR/lab/netsentinel.clab.yml" ]; then
  containerlab destroy -t "$ROOT_DIR/lab/netsentinel.clab.yml" --cleanup || true
fi

echo "Cleaning leftover iptables FORWARD rules for $BRIDGE..."
sudo iptables -vL FORWARD --line-numbers -n \
  | { grep "set by containerlab" || true; } \
  | { grep "$BRIDGE" || true; } \
  | awk '{print $1}' \
  | sort -rn \
  | xargs -r -I {} sudo iptables -D FORWARD {}

if ip link show "$BRIDGE" >/dev/null 2>&1; then
  echo "Deleting Linux bridge $BRIDGE..."
  sudo ip link set "$BRIDGE" down || true
  sudo ip link delete "$BRIDGE" type bridge || true
fi

echo "Lab torn down cleanly."
