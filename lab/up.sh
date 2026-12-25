#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BRIDGE="br-svc"

if ! ip link show "$BRIDGE" >/dev/null 2>&1; then
  echo "Creating Linux bridge $BRIDGE..."
  sudo ip link add name "$BRIDGE" type bridge
fi
sudo ip link set "$BRIDGE" up

for r in r1 r2 r3 r4; do
  mkdir -p "$ROOT_DIR/lab/logs/$r"
  chmod 0777 "$ROOT_DIR/lab/logs/$r"
done

echo "Building client image netsentinel-client:3.20..."
docker build -t netsentinel-client:3.20 "$ROOT_DIR/lab/docker/client"

echo "Deploying Containerlab topology..."
containerlab deploy -t "$ROOT_DIR/lab/netsentinel.clab.yml" --reconfigure

echo "Making FRR log files host-readable..."
for r in r1 r2 r3 r4; do
  for _ in $(seq 1 10); do
    [ -e "$ROOT_DIR/lab/logs/$r/frr.log" ] && break
    sleep 1
  done
  if [ -e "$ROOT_DIR/lab/logs/$r/frr.log" ]; then
    sudo chmod 0644 "$ROOT_DIR/lab/logs/$r/frr.log"
  fi
done
