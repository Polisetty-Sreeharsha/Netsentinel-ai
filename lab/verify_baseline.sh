#!/usr/bin/env bash
set -euo pipefail

echo "Validating FRR startup configs (vtysh -C)..."
for r in r1 r2 r3 r4; do
  docker exec "clab-netsentinel-${r}" vtysh -C
  echo "  $r config syntax OK"
done

echo ""
echo "Waiting up to 60s for OSPF Full adjacencies (3 per router)..."
for attempt in $(seq 1 12); do
  all_full=1
  for r in r1 r2 r3 r4; do
    full_count=$(docker exec "clab-netsentinel-${r}" vtysh -c "show ip ospf neighbor" | grep -c "Full" || true)
    if [ "$full_count" -ne 3 ]; then
      all_full=0
      echo "  [try $attempt/12] $r has $full_count/3 Full neighbors"
    fi
  done
  if [ "$all_full" -eq 1 ]; then
    echo "PASS: All 4 routers have 3 Full OSPF neighbors."
    break
  fi
  sleep 5
done

if [ "${all_full:-0}" -ne 1 ]; then
  echo "FAIL: OSPF did not reach 3 Full neighbors on all routers."
  for r in r1 r2 r3 r4; do
    echo "--- $r ---"
    docker exec "clab-netsentinel-${r}" vtysh -c "show ip ospf neighbor"
  done
  exit 1
fi

echo ""
echo "Checking ICMP reachability across data plane..."
docker exec clab-netsentinel-client-a ping -c 2 -W 2 10.10.20.10
docker exec clab-netsentinel-client-a ping -c 2 -W 2 10.20.0.10
docker exec clab-netsentinel-client-a ping -c 2 -W 2 10.20.0.20
docker exec clab-netsentinel-client-b ping -c 2 -W 2 10.10.10.10

echo ""
echo "Checking DNS resolution from both clients..."
DNS_A=$(docker exec clab-netsentinel-client-a dig @10.20.0.10 http.netsentinel.local +short +time=2 +tries=2 || true)
DNS_B=$(docker exec clab-netsentinel-client-b dig @10.20.0.10 http.netsentinel.local +short +time=2 +tries=2 || true)
echo "client-a resolved http.netsentinel.local -> ${DNS_A:-<empty>}"
echo "client-b resolved http.netsentinel.local -> ${DNS_B:-<empty>}"
if [ "$DNS_A" != "10.20.0.20" ] || [ "$DNS_B" != "10.20.0.20" ]; then
  echo "FAIL: DNS lookup did not return 10.20.0.20"
  docker logs --tail 20 clab-netsentinel-dns 2>&1 || true
  exit 1
fi

echo ""
echo "Checking HTTP reachability (by IP and DNS name)..."
docker exec clab-netsentinel-client-a curl -sf --max-time 3 http://10.20.0.20/
echo ""
docker exec clab-netsentinel-client-a curl -sf --max-time 3 http://http.netsentinel.local/
echo ""
docker exec clab-netsentinel-client-b curl -sf --max-time 3 http://http.netsentinel.local/
echo ""

echo ""
echo "Checking FRR log files on r1-r4..."
for r in r1 r2 r3 r4; do
  ls -la "lab/logs/$r/"
done
if [ -s lab/logs/r1/frr.log ]; then
  echo "--- r1 frr.log (last 10 lines) ---"
  tail -n 10 lab/logs/r1/frr.log
else
  echo "WARN: lab/logs/r1/frr.log is missing or empty; checking /etc/motd and docker logs..."
  docker exec clab-netsentinel-r1 cat /etc/motd 2>&1 || true
  docker logs --tail 20 clab-netsentinel-r1 2>&1 || true
fi

echo ""
echo "BASELINE OK: OSPF, ICMP, DNS, and HTTP all passed."
