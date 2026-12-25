from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import logging
import signal
import subprocess
import time
from typing import Any

from collectors.common import load_device_and_interface_maps, read_active_episode_id, utc_now
from fault_injector.config import LabConfig, load_config
from storage.db import create_db_engine, init_db
from storage.models import Interface, InterfaceMetric, OspfNeighbor
from storage.seed import seed_topology


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("counter_poller")


def parse_ip_link_json(stdout: str, tracked_ifnames: set[str]) -> list[dict[str, Any]]:
    raw_items = json.loads(stdout)
    if not isinstance(raw_items, list):
        return []
    parsed: list[dict[str, Any]] = []
    for item in raw_items:
        ifname = item.get("ifname")
        if ifname not in tracked_ifnames:
            continue
        stats = item.get("stats64") or item.get("stats") or {}
        rx = stats.get("rx") or item.get("rx") or {}
        tx = stats.get("tx") or item.get("tx") or {}
        flags = item.get("flags") or []
        admin_state = "UP" if "UP" in flags else "DOWN"
        parsed.append(
            {
                "ifname": ifname,
                "mtu": item.get("mtu"),
                "admin_state": admin_state,
                "oper_state": str(item.get("operstate", "UNKNOWN")).upper(),
                "in_octets": rx.get("bytes"),
                "out_octets": tx.get("bytes"),
                "in_errors": rx.get("errors"),
                "out_drops": tx.get("dropped"),
            }
        )
    return parsed


def _resolve_ospf_ifname(entry: dict[str, Any], subnet_to_ifname: list[tuple[ipaddress.IPv4Network, str]]) -> str | None:
    raw_if = entry.get("ifaceName") or entry.get("interfaceName") or entry.get("interface") or entry.get("iface")
    if isinstance(raw_if, str) and raw_if:
        return raw_if.split(":")[0]
    addr = entry.get("address") or entry.get("ifaceAddress") or entry.get("nbrAddress")
    if isinstance(addr, str):
        try:
            ip = ipaddress.ip_address(addr)
            for net, ifname in subnet_to_ifname:
                if ip in net:
                    return ifname
        except ValueError:
            pass
    return None


def parse_ospf_neighbors_json(
    stdout: str,
    subnet_to_ifname: list[tuple[ipaddress.IPv4Network, str]],
) -> list[dict[str, Any]]:
    data = json.loads(stdout)
    nbrs_root = data.get("neighbors", {})
    if not isinstance(nbrs_root, dict):
        return []
    rows: list[dict[str, Any]] = []
    for nbr_id, entries in nbrs_root.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            raw_state = str(entry.get("nbrState") or entry.get("state") or entry.get("converged") or "Unknown")
            clean_state = raw_state.split("/")[0]
            rows.append(
                {
                    "neighbor_id": str(nbr_id),
                    "ifname": _resolve_ospf_ifname(entry, subnet_to_ifname),
                    "state": clean_state,
                }
            )
    return rows


def _router_subnets(cfg: LabConfig, router: str) -> list[tuple[ipaddress.IPv4Network, str]]:
    out: list[tuple[ipaddress.IPv4Network, str]] = []
    for link in cfg.transit_links:
        net = ipaddress.ip_network(link.subnet, strict=False)
        if link.a.node == router:
            out.append((net, link.a.ifname))
        elif link.b.node == router:
            out.append((net, link.b.ifname))
    return out


def _poll_router(
    cfg: LabConfig,
    router: str,
    tracked_ifnames: set[str],
    dev_map: dict[str, int],
    iface_map: dict[tuple[str, str], int],
    episode_id: str | None,
) -> tuple[list[InterfaceMetric], list[OspfNeighbor], list[dict[str, Any]]]:
    c_name = cfg.container_name(router)
    dev_id = dev_map[router]
    observed_at = utc_now()
    metrics: list[InterfaceMetric] = []
    ospf_rows: list[OspfNeighbor] = []
    iface_updates: list[dict[str, Any]] = []

    try:
        link_proc = subprocess.run(
            ["docker", "exec", c_name, "ip", "-j", "-s", "link", "show"],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if link_proc.returncode == 0 and link_proc.stdout.strip():
            for row in parse_ip_link_json(link_proc.stdout, tracked_ifnames):
                iface_id = iface_map.get((router, row["ifname"]))
                if iface_id is None:
                    continue
                metrics.append(
                    InterfaceMetric(
                        device_id=dev_id,
                        interface_id=iface_id,
                        observed_at=observed_at,
                        in_octets=row["in_octets"],
                        out_octets=row["out_octets"],
                        in_errors=row["in_errors"],
                        out_drops=row["out_drops"],
                        oper_state=row["oper_state"],
                        episode_id=episode_id,
                    )
                )
                iface_updates.append(
                    {
                        "id": iface_id,
                        "mtu": row["mtu"],
                        "admin_state": row["admin_state"],
                        "oper_state": row["oper_state"],
                    }
                )
        else:
            logger.warning("ip link poll failed on %s (rc=%s)", router, link_proc.returncode)
    except Exception as exc:
        logger.warning("ip link poll error on %s: %s", router, exc)

    try:
        ospf_proc = subprocess.run(
            ["docker", "exec", c_name, "vtysh", "-c", "show ip ospf neighbor json"],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if ospf_proc.returncode == 0 and ospf_proc.stdout.strip():
            for row in parse_ospf_neighbors_json(ospf_proc.stdout, _router_subnets(cfg, router)):
                ifname = row["ifname"]
                iface_id = iface_map.get((router, ifname)) if ifname else None
                ospf_rows.append(
                    OspfNeighbor(
                        device_id=dev_id,
                        neighbor_id=row["neighbor_id"],
                        interface_id=iface_id,
                        state=row["state"],
                        observed_at=observed_at,
                        episode_id=episode_id,
                    )
                )
        else:
            logger.warning("OSPF poll failed on %s (rc=%s)", router, ospf_proc.returncode)
    except Exception as exc:
        logger.warning("OSPF poll error on %s: %s", router, exc)

    return metrics, ospf_rows, iface_updates


def run_poller(
    *,
    config_path: str,
    database_url: str | None,
    interval_s: float,
    duration_s: float | None,
    once: bool,
    episode_id_override: str | None,
) -> int:
    cfg = load_config(config_path)
    engine = create_db_engine(database_url)
    session_factory = init_db(engine)
    with session_factory() as session:
        seed_topology(session, cfg)
        dev_map, iface_map = load_device_and_interface_maps(session)

    router_ifnames: dict[str, set[str]] = {r: set() for r in cfg.routers}
    for r, ifn in cfg.router_data_interfaces():
        router_ifnames.setdefault(r, set()).add(ifn)

    stop = False

    def _sig(_signum: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    start_mono = time.monotonic()
    logger.info("counter_poller started (interval=%ss, routers=%s)", interval_s, sorted(cfg.routers))

    with ThreadPoolExecutor(max_workers=len(cfg.routers)) as pool:
        while not stop:
            tick_start = time.monotonic()
            ep_id = read_active_episode_id(cfg.runs_dir, episode_id_override)
            futs = [
                pool.submit(_poll_router, cfg, r, router_ifnames[r], dev_map, iface_map, ep_id)
                for r in sorted(cfg.routers)
            ]
            all_metrics: list[InterfaceMetric] = []
            all_ospf: list[OspfNeighbor] = []
            all_updates: list[dict[str, Any]] = []
            for f in futs:
                m, o, u = f.result()
                all_metrics.extend(m)
                all_ospf.extend(o)
                all_updates.extend(u)

            with session_factory() as session:
                session.add_all(all_metrics)
                session.add_all(all_ospf)
                for upd in all_updates:
                    iface = session.get(Interface, upd["id"])
                    if iface is not None:
                        iface.mtu = upd["mtu"]
                        iface.admin_state = upd["admin_state"]
                        iface.oper_state = upd["oper_state"]
                session.commit()

            logger.info("Tick stored %d interface_metrics, %d ospf_neighbors",
                        len(all_metrics), len(all_ospf))
            if once:
                break
            if duration_s is not None and (time.monotonic() - start_mono) >= duration_s:
                break
            elapsed = time.monotonic() - tick_start
            sleep_for = max(0.0, interval_s - elapsed)
            if sleep_for > 0:
                time.sleep(sleep_for)

    logger.info("counter_poller stopped")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Poll interface counters and OSPF neighbors into NetSentinel DB")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--database-url", default=None)
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--duration-s", type=float, default=None)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--episode-id", default=None)
    args = parser.parse_args()
    return run_poller(
        config_path=args.config,
        database_url=args.database_url,
        interval_s=args.interval,
        duration_s=args.duration_s,
        once=args.once,
        episode_id_override=args.episode_id,
    )


if __name__ == "__main__":
    raise SystemExit(main())
