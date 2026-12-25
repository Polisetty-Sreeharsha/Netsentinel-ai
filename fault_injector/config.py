from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class LinkEndpoint:
    node: str
    ifname: str
    ip: str

    @property
    def ip_only(self) -> str:
        return str(ipaddress.ip_interface(self.ip).ip)


@dataclass(frozen=True)
class TransitLink:
    name: str
    subnet: str
    a: LinkEndpoint
    b: LinkEndpoint


@dataclass(frozen=True)
class RouterInfo:
    name: str
    router_id: str
    lan_if: str | None
    lan_ip: str | None
    lan_subnet: str | None


@dataclass(frozen=True)
class HostInfo:
    name: str
    ifname: str
    ip: str
    gw: str
    domain: str | None = None

    @property
    def ip_only(self) -> str:
        return str(ipaddress.ip_interface(self.ip).ip)


@dataclass(frozen=True)
class LabConfig:
    root_dir: Path
    lab_name: str
    topology_file: Path
    topology_version: int
    data_plane_subnet: str
    runs_dir: Path
    baseline_seconds: int
    fault_seconds: int
    recovery_seconds: int
    duration_jitter_seconds: int
    dead_resolver_ip: str
    loss_train_pcts: list[int]
    loss_holdout_pcts: list[int]
    loss_burst_pct: int
    loss_burst_corr: int
    latency_train_ms: list[int]
    latency_holdout_ms: list[int]
    jitter_min_ms: int
    jitter_max_ms: int
    mtu_side_a: int
    mtu_side_b: int
    transit_links: list[TransitLink]
    routers: dict[str, RouterInfo]
    hosts: dict[str, HostInfo]

    def container_name(self, node: str) -> str:
        return f"clab-{self.lab_name}-{node}"

    def client_links(self) -> list[TransitLink]:
        links: list[TransitLink] = []
        for host_name, host in self.hosts.items():
            if not host_name.startswith("client-"):
                continue
            for r_name, router in self.routers.items():
                if not router.lan_ip or not router.lan_if:
                    continue
                if ipaddress.ip_interface(router.lan_ip).network == ipaddress.ip_interface(host.ip).network:
                    links.append(
                        TransitLink(
                            name=f"{r_name}-{host_name}",
                            subnet=str(ipaddress.ip_interface(router.lan_ip).network),
                            a=LinkEndpoint(node=r_name, ifname=router.lan_if, ip=router.lan_ip),
                            b=LinkEndpoint(node=host_name, ifname=host.ifname, ip=host.ip),
                        )
                    )
        return links

    def all_faultable_links(self) -> list[TransitLink]:
        return [*self.transit_links, *self.client_links()]

    def router_data_interfaces(self) -> list[tuple[str, str]]:
        pairs: set[tuple[str, str]] = set()
        for link in self.transit_links:
            pairs.add((link.a.node, link.a.ifname))
            pairs.add((link.b.node, link.b.ifname))
        for r_name, router in self.routers.items():
            if router.lan_if:
                pairs.add((r_name, router.lan_if))
        return sorted(pairs)


def _load_yaml(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Expected mapping in YAML file: {path}")
    return data


def load_config(config_path: Path | str = "config.yaml") -> LabConfig:
    cfg_file = Path(config_path).resolve()
    root_dir = cfg_file.parent
    raw_cfg = _load_yaml(cfg_file)
    lab_raw = raw_cfg["lab"]
    ep_raw = raw_cfg["episodes"]
    fault_raw = raw_cfg["faults"]

    addr_path = (root_dir / lab_raw["addressing_file"]).resolve()
    addr = _load_yaml(addr_path)

    transit_links = [
        TransitLink(
            name=item["name"],
            subnet=item["subnet"],
            a=LinkEndpoint(**item["a"]),
            b=LinkEndpoint(**item["b"]),
        )
        for item in addr["transit_links"]
    ]

    routers: dict[str, RouterInfo] = {}
    for name, info in addr["routers"].items():
        routers[name] = RouterInfo(
            name=name,
            router_id=info["router_id"],
            lan_if=info.get("lan_if") or info.get("service_if"),
            lan_ip=info.get("lan_ip") or info.get("service_ip"),
            lan_subnet=info.get("lan_subnet"),
        )

    hosts: dict[str, HostInfo] = {
        name: HostInfo(
            name=name,
            ifname=info["ifname"],
            ip=info["ip"],
            gw=info["gw"],
            domain=info.get("domain"),
        )
        for name, info in addr["hosts"].items()
    }

    burst = fault_raw["packet_loss"]["burst_variant"]

    return LabConfig(
        root_dir=root_dir,
        lab_name=lab_raw["name"],
        topology_file=(root_dir / lab_raw["topology_file"]).resolve(),
        topology_version=int(addr["topology_version"]),
        data_plane_subnet=lab_raw["data_plane_subnet"],
        runs_dir=(root_dir / ep_raw["runs_dir"]).resolve(),
        baseline_seconds=int(ep_raw["baseline_seconds"]),
        fault_seconds=int(ep_raw["fault_seconds"]),
        recovery_seconds=int(ep_raw["recovery_seconds"]),
        duration_jitter_seconds=int(ep_raw["duration_jitter_seconds"]),
        dead_resolver_ip=str(ipaddress.ip_address(fault_raw["dead_resolver_ip"])),
        loss_train_pcts=[int(x) for x in fault_raw["packet_loss"]["train_pcts"]],
        loss_holdout_pcts=[int(x) for x in fault_raw["packet_loss"]["param_holdout_pcts"]],
        loss_burst_pct=int(burst["loss_pct"]),
        loss_burst_corr=int(burst["corr_pct"]),
        latency_train_ms=[int(x) for x in fault_raw["high_latency"]["train_delay_ms"]],
        latency_holdout_ms=[int(x) for x in fault_raw["high_latency"]["param_holdout_delay_ms"]],
        jitter_min_ms=int(fault_raw["high_latency"]["jitter_min_ms"]),
        jitter_max_ms=int(fault_raw["high_latency"]["jitter_max_ms"]),
        mtu_side_a=int(fault_raw["mtu_mismatch"]["side_a_mtu"]),
        mtu_side_b=int(fault_raw["mtu_mismatch"]["side_b_mtu"]),
        transit_links=transit_links,
        routers=routers,
        hosts=hosts,
    )
