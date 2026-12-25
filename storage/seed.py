from __future__ import annotations

import argparse
from datetime import datetime
import json
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from fault_injector.config import LabConfig, load_config
from storage.db import create_db_engine, init_db
from storage.models import Device, Episode, Interface, Link, utc_now


def _get_or_create_device(
    session: Session,
    *,
    name: str,
    role: str,
    router_id: str | None,
    topology_version: int,
) -> Device:
    existing = session.scalar(select(Device).where(Device.name == name))
    if existing is not None:
        existing.role = role
        existing.router_id = router_id
        existing.topology_version = topology_version
        return existing
    dev = Device(name=name, role=role, router_id=router_id, topology_version=topology_version)
    session.add(dev)
    session.flush()
    return dev


def _get_or_create_interface(
    session: Session,
    *,
    device_id: int,
    name: str,
    ip: str | None,
) -> Interface:
    existing = session.scalar(
        select(Interface).where(Interface.device_id == device_id, Interface.name == name)
    )
    if existing is not None:
        if ip is not None:
            existing.ip = ip
        return existing
    iface = Interface(device_id=device_id, name=name, ip=ip)
    session.add(iface)
    session.flush()
    return iface


def seed_topology(session: Session, cfg: LabConfig) -> dict[str, int]:
    devices: dict[str, Device] = {}
    interfaces: dict[tuple[str, str], Interface] = {}

    for name, router in sorted(cfg.routers.items()):
        dev = _get_or_create_device(
            session,
            name=name,
            role="router",
            router_id=router.router_id,
            topology_version=cfg.topology_version,
        )
        devices[name] = dev
        if router.lan_if:
            interfaces[(name, router.lan_if)] = _get_or_create_interface(
                session, device_id=dev.id, name=router.lan_if, ip=router.lan_ip
            )

    for name, host in sorted(cfg.hosts.items()):
        if name.startswith("client-"):
            role = "client"
        elif name == "dns":
            role = "dns"
        elif name == "http":
            role = "http"
        else:
            role = "host"
        dev = _get_or_create_device(
            session,
            name=name,
            role=role,
            router_id=None,
            topology_version=cfg.topology_version,
        )
        devices[name] = dev
        interfaces[(name, host.ifname)] = _get_or_create_interface(
            session, device_id=dev.id, name=host.ifname, ip=host.ip
        )

    for link in cfg.all_faultable_links():
        for ep in (link.a, link.b):
            key = (ep.node, ep.ifname)
            if key not in interfaces:
                interfaces[key] = _get_or_create_interface(
                    session,
                    device_id=devices[ep.node].id,
                    name=ep.ifname,
                    ip=ep.ip,
                )
        existing = session.scalar(
            select(Link).where(Link.name == link.name, Link.topology_version == cfg.topology_version)
        )
        if existing is None:
            session.add(
                Link(
                    name=link.name,
                    endpoint_a_if=interfaces[(link.a.node, link.a.ifname)].id,
                    endpoint_b_if=interfaces[(link.b.node, link.b.ifname)].id,
                    cost=10,
                    topology_version=cfg.topology_version,
                )
            )

    session.commit()
    return {
        "devices": len(devices),
        "interfaces": len(interfaces),
        "links": len(cfg.all_faultable_links()),
    }


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def import_manifests(session: Session, manifests_path: Path) -> int:
    if not manifests_path.exists():
        return 0
    count = 0
    for line in manifests_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        raw = json.loads(line)
        ep_id = raw["episode_id"]
        if session.get(Episode, ep_id) is not None:
            continue
        session.add(
            Episode(
                id=ep_id,
                scenario=raw["scenario"],
                fault_class=raw["fault_class"],
                split_tag=raw.get("split_tag", "manual"),
                params_json=raw.get("params", {}),
                started_at=_parse_iso(raw.get("started_at")) or utc_now(),
                fault_started_at=_parse_iso(raw.get("fault_started_at")),
                fault_ended_at=_parse_iso(raw.get("fault_ended_at")),
                ended_at=_parse_iso(raw.get("ended_at")),
                seed=raw.get("seed"),
                topology_version=int(raw.get("topology_version", 1)),
                status=raw.get("status", "unknown"),
            )
        )
        count += 1
    session.commit()
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description="Initialize NetSentinel DB and seed topology")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--database-url", default=None)
    parser.add_argument("--import-manifests", action="store_true")
    args = parser.parse_args()

    cfg = load_config(args.config)
    engine = create_db_engine(args.database_url)
    session_factory = init_db(engine)
    with session_factory() as session:
        counts = seed_topology(session, cfg)
        imported = 0
        if args.import_manifests:
            imported = import_manifests(session, cfg.runs_dir / "manifests.jsonl")
    print(f"DB initialized ({engine.url}): {counts}, manifests_imported={imported}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
