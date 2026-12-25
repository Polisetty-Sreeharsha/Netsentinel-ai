from __future__ import annotations

from collections import defaultdict, deque
import ipaddress
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from features.extractor import as_utc
from storage.models import (
    Device,
    Event,
    Interface,
    InterfaceMetric,
    Link,
    OspfNeighbor,
    ProbeResult,
)


def _load_topology(
    session: Session,
    topology_version: int,
) -> tuple[
    dict[int, Device],
    dict[str, int],
    dict[str, int],
    dict[int, set[int]],
    dict[int, str],
    set[int],
]:
    devices = {
        d.id: d
        for d in session.scalars(
            select(Device).where(Device.topology_version == topology_version)
        ).all()
    }
    if not devices:
        devices = {d.id: d for d in session.scalars(select(Device)).all()}

    interfaces = session.scalars(select(Interface)).all()
    if_to_dev = {i.id: i.device_id for i in interfaces}
    ip_to_dev: dict[str, int] = {}
    subnet_members: dict[ipaddress.IPv4Network, list[tuple[int, str]]] = defaultdict(list)

    for iface in interfaces:
        if iface.device_id not in devices or not iface.ip:
            continue
        try:
            net_if = ipaddress.ip_interface(iface.ip)
            ip_to_dev[str(net_if.ip)] = iface.device_id
            if net_if.network.prefixlen < 30:
                subnet_members[net_if.network].append(
                    (iface.device_id, devices[iface.device_id].role)
                )
        except ValueError:
            continue

    rid_to_dev = {d.router_id: d.id for d in devices.values() if d.router_id}
    adj: dict[int, set[int]] = {did: set() for did in devices}

    links = session.scalars(
        select(Link).where(Link.topology_version == topology_version)
    ).all()
    for lnk in links:
        da = if_to_dev.get(lnk.endpoint_a_if)
        db = if_to_dev.get(lnk.endpoint_b_if)
        if da is not None and db is not None and da in adj and db in adj and da != db:
            adj[da].add(db)
            adj[db].add(da)

    # Connect shared /24 LAN hosts (e.g. dns, http on br-svc) to routers on the same subnet.
    for members in subnet_members.values():
        routers = [did for did, role in members if role == "router"]
        hosts = [did for did, role in members if role != "router"]
        for h in hosts:
            for r in routers:
                adj[h].add(r)
                adj[r].add(h)

    router_ids = {did for did, d in devices.items() if d.role == "router"}
    role_to_dev = {d.role: d.id for d in devices.values() if d.role in {"dns", "http"}}
    return devices, ip_to_dev, rid_to_dev, adj, {k: devices[v].name for k, v in role_to_dev.items()}, router_ids


def _all_shortest_path_nodes(
    adj: dict[int, set[int]],
    devices: dict[int, Device],
    start: int,
    end: int,
) -> set[int]:
    if start == end or start not in adj or end not in adj:
        return {start} if start in adj else set()
    dist: dict[int, int] = {start: 0}
    parents: dict[int, set[int]] = defaultdict(set)
    q: deque[int] = deque([start])

    while q:
        cur = q.popleft()
        cur_d = dist[cur]
        if end in dist and cur_d >= dist[end]:
            continue
        for nxt in adj[cur]:
            # Only traverse routers as intermediate transit nodes.
            if nxt != end and devices[nxt].role != "router":
                continue
            nd = cur_d + 1
            if nxt not in dist:
                dist[nxt] = nd
                parents[nxt].add(cur)
                q.append(nxt)
            elif nd == dist[nxt]:
                parents[nxt].add(cur)

    if end not in dist:
        return set()
    nodes: set[int] = set()
    stack = [end]
    while stack:
        node = stack.pop()
        if node in nodes:
            continue
        nodes.add(node)
        stack.extend(parents[node])
    return nodes


def _resolve_probe_target_device(
    probe: ProbeResult,
    ip_to_dev: dict[str, int],
    devices: dict[int, Device],
) -> int | None:
    dns_id = next((d.id for d in devices.values() if d.role == "dns"), None)
    http_id = next((d.id for d in devices.values() if d.role == "http"), None)
    if probe.protocol == "dns":
        return dns_id
    if probe.protocol == "http":
        host = urlparse(probe.target).hostname or ""
        if host in ip_to_dev:
            return ip_to_dev[host]
        if probe.error_type == "dns_resolve_failed":
            return dns_id
        return http_id
    return ip_to_dev.get(probe.target)


def rank_root_causes(
    session: Session,
    *,
    events: list[Event],
    probes: list[ProbeResult],
    metrics: list[InterfaceMetric],
    ospf_rows: list[OspfNeighbor],
    topology_version: int = 1,
    latency_threshold_ms: float = 50.0,
) -> list[dict[str, Any]]:
    devices, ip_to_dev, rid_to_dev, adj, _roles, router_ids = _load_topology(
        session, topology_version
    )
    terms: dict[int, dict[str, float]] = {did: defaultdict(float) for did in devices}

    # 1. Control-plane & device events
    sev_w = {"emergency": 2.0, "alert": 2.0, "critical": 2.0, "error": 1.5, "warning": 1.0, "notice": 0.4}
    for ev in events:
        if ev.device_id not in terms:
            continue
        w = sev_w.get(ev.severity, 0.0)
        if "AdjChg" in ev.message or ev.facility.upper() == "ZEBRA":
            w = max(w, 0.8)
        if w > 0:
            terms[ev.device_id]["event_signal"] += w

    # 2. Interface oper_state & missing router telemetry
    latest_if: dict[tuple[int, int], InterfaceMetric] = {}
    reporting_routers: set[int] = set()
    for m in sorted(metrics, key=lambda r: as_utc(r.observed_at)):
        latest_if[(m.device_id, m.interface_id)] = m
        if m.device_id in router_ids:
            reporting_routers.add(m.device_id)

    for (did, _ifid), m in latest_if.items():
        if did in terms and (m.oper_state or "").upper() in {"DOWN", "LOWERLAYERDOWN"}:
            terms[did]["iface_down"] += 3.5

    if reporting_routers:
        for rid in router_ids - reporting_routers:
            terms[rid]["missing_telemetry"] += 5.0

    # 3. OSPF peer perspective (missing neighbor & non-Full state at latest tick per router)
    latest_ospf_ts: dict[int, Any] = {}
    for o in ospf_rows:
        ts = as_utc(o.observed_at)
        if o.device_id not in latest_ospf_ts or ts > latest_ospf_ts[o.device_id]:
            latest_ospf_ts[o.device_id] = ts

    seen_nbrs: dict[int, dict[str, str]] = defaultdict(dict)
    for o in ospf_rows:
        if o.device_id in latest_ospf_ts and as_utc(o.observed_at) == latest_ospf_ts[o.device_id]:
            seen_nbrs[o.device_id][o.neighbor_id] = o.state

    for r_dev, nbr_map in seen_nbrs.items():
        for nbr_rid, state in nbr_map.items():
            peer_id = rid_to_dev.get(nbr_rid)
            if state != "Full":
                terms[r_dev]["ospf_non_full"] += 0.5
                if peer_id is not None:
                    terms[peer_id]["ospf_non_full"] += 1.0
        for peer_id in adj.get(r_dev, set()) & router_ids:
            peer_rid = devices[peer_id].router_id
            if peer_rid and peer_rid not in nbr_map:
                terms[peer_id]["ospf_peer_missing"] += 2.0

    # 4. Data-plane probes mapped to services and shortest-path routers
    for p in probes:
        failed = not p.success
        lossy = (p.loss_pct or 0.0) > 0.0 or p.error_type == "partial_loss"
        slow = p.protocol == "icmp" and p.rtt_ms is not None and p.rtt_ms >= latency_threshold_ms
        if not (failed or lossy or slow):
            continue
        tgt_id = _resolve_probe_target_device(p, ip_to_dev, devices)
        if tgt_id is None:
            continue
        if p.protocol == "dns" or p.error_type == "dns_resolve_failed":
            terms[tgt_id]["service_failure"] += 3.0
            continue
        weight = 1.5 if failed else (1.2 if lossy else 1.0)
        if devices[tgt_id].role in {"dns", "http"} and failed:
            terms[tgt_id]["endpoint_failure"] += 1.0
        sp_nodes = _all_shortest_path_nodes(adj, devices, p.source_id, tgt_id)
        transit = [n for n in sp_nodes if n in router_ids]
        if transit:
            share = weight / len(transit)
            for n in transit:
                terms[n]["probe_path"] += share

    ranked: list[dict[str, Any]] = []
    for did, dev in devices.items():
        bd = {k: round(v, 3) for k, v in terms[did].items() if v > 0}
        total = round(sum(bd.values()), 3)
        if total > 0:
            ranked.append(
                {
                    "node_id": did,
                    "device_name": dev.name,
                    "role": dev.role,
                    "score": total,
                    "term_breakdown": bd,
                }
            )
    ranked.sort(key=lambda r: (-r["score"], r["device_name"]))
    for idx, row in enumerate(ranked, start=1):
        row["rank"] = idx
    return ranked
