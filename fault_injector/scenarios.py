from __future__ import annotations

from dataclasses import dataclass, field
import random
import re
from typing import Any

from fault_injector.config import LabConfig, TransitLink


KNOWN_SCENARIOS = (
    "healthy",
    "link_down",
    "packet_loss",
    "high_latency",
    "dns_failure",
    "router_down",
)
UNSEEN_SCENARIOS = ("mtu_mismatch", "http_block")
ALL_SCENARIOS = (*KNOWN_SCENARIOS, *UNSEEN_SCENARIOS)

_MTU_RE = re.compile(r"\bmtu\s+(\d+)\b")


@dataclass(frozen=True)
class CommandStep:
    argv: list[str]
    ignore_substrings: tuple[str, ...] = ()
    description: str = ""


@dataclass(frozen=True)
class FaultPlan:
    fault_class: str
    params: dict[str, Any]
    apply_steps: list[CommandStep] = field(default_factory=list)
    cleanup_steps: list[CommandStep] = field(default_factory=list)
    requires_mtu_snapshot: tuple[tuple[str, str], ...] = ()
    target_mtu_pair: tuple[int, int] | None = None
    requires_iptables_node: str | None = None


def parse_mtu(ip_link_output: str) -> int:
    match = _MTU_RE.search(ip_link_output)
    if not match:
        raise ValueError(f"Could not parse MTU from output: {ip_link_output!r}")
    return int(match.group(1))


def _pick_link(links: list[TransitLink], rng: random.Random, target: str | None) -> TransitLink:
    if target:
        for link in links:
            if link.name == target:
                return link
        valid = ", ".join(link.name for link in links)
        raise ValueError(f"Unknown link target {target!r}. Valid options: {valid}")
    return rng.choice(links)


def _resolv_conf_cmd(container: str, nameserver_ip: str, desc: str) -> CommandStep:
    return CommandStep(
        argv=["docker", "exec", container, "sh", "-c", f"echo 'nameserver {nameserver_ip}' > /etc/resolv.conf"],
        description=desc,
    )


def build_fault_plan(
    cfg: LabConfig,
    scenario: str,
    rng: random.Random,
    *,
    split_tag: str = "manual",
    target: str | None = None,
    loss_pct: int | None = None,
    burst_corr: int | None = None,
    delay_ms: int | None = None,
    jitter_ms: int | None = None,
    dns_mode: str | None = None,
) -> FaultPlan:
    if scenario not in ALL_SCENARIOS:
        raise ValueError(f"Unsupported scenario {scenario!r}. Choose from: {', '.join(ALL_SCENARIOS)}")

    if scenario == "healthy":
        load_level = rng.choice(["light", "medium", "heavy"])
        return FaultPlan(
            fault_class="healthy",
            params={"traffic_load": load_level},
        )

    if scenario == "link_down":
        link = _pick_link(cfg.all_faultable_links(), rng, target)
        c_name = cfg.container_name(link.a.node)
        return FaultPlan(
            fault_class="link_down",
            params={"link": link.name, "node": link.a.node, "ifname": link.a.ifname, "peer": link.b.node},
            apply_steps=[
                CommandStep(
                    argv=["docker", "exec", c_name, "ip", "link", "set", "dev", link.a.ifname, "down"],
                    description=f"Bring down {link.a.node}:{link.a.ifname}",
                )
            ],
            cleanup_steps=[
                CommandStep(
                    argv=["docker", "exec", c_name, "ip", "link", "set", "dev", link.a.ifname, "up"],
                    description=f"Bring up {link.a.node}:{link.a.ifname}",
                )
            ],
        )

    if scenario == "packet_loss":
        link = _pick_link(cfg.transit_links, rng, target)
        c_name = cfg.container_name(link.a.node)
        corr = burst_corr
        if loss_pct is None:
            if split_tag == "param_holdout":
                pct = rng.choice(cfg.loss_holdout_pcts)
                corr = 0 if corr is None else corr
            elif corr is None and rng.random() < 0.15:
                pct = cfg.loss_burst_pct
                corr = cfg.loss_burst_corr
            else:
                pct = rng.choice(cfg.loss_train_pcts)
                corr = 0 if corr is None else corr
        else:
            pct = loss_pct
            corr = 0 if corr is None else corr

        if not (1 <= pct <= 100):
            raise ValueError(f"loss_pct must be between 1 and 100, got {pct}")
        if not (0 <= corr <= 100):
            raise ValueError(f"burst_corr must be between 0 and 100, got {corr}")

        netem_args = ["loss", "random", f"{pct}%"]
        if corr > 0:
            netem_args.append(f"{corr}%")

        return FaultPlan(
            fault_class="packet_loss",
            params={
                "link": link.name,
                "node": link.a.node,
                "ifname": link.a.ifname,
                "peer": link.b.node,
                "loss_pct": pct,
                "burst_corr_pct": corr,
                "direction": "egress_a",
            },
            apply_steps=[
                CommandStep(
                    argv=["docker", "exec", c_name, "tc", "qdisc", "replace", "dev", link.a.ifname, "root", "netem", *netem_args],
                    description=f"Apply netem {' '.join(netem_args)} on {link.a.node}:{link.a.ifname}",
                )
            ],
            cleanup_steps=[
                CommandStep(
                    argv=["docker", "exec", c_name, "tc", "qdisc", "del", "dev", link.a.ifname, "root"],
                    ignore_substrings=("Cannot delete qdisc", "No such file or directory"),
                    description=f"Remove root qdisc on {link.a.node}:{link.a.ifname}",
                )
            ],
        )

    if scenario == "high_latency":
        link = _pick_link(cfg.transit_links, rng, target)
        c_name = cfg.container_name(link.a.node)
        if delay_ms is None:
            pool = cfg.latency_holdout_ms if split_tag == "param_holdout" else cfg.latency_train_ms
            chosen_delay = rng.choice(pool)
        else:
            chosen_delay = delay_ms

        chosen_jitter = rng.randint(cfg.jitter_min_ms, cfg.jitter_max_ms) if jitter_ms is None else jitter_ms
        if chosen_delay <= 0 or chosen_jitter < 0:
            raise ValueError(f"Invalid latency/jitter: delay_ms={chosen_delay}, jitter_ms={chosen_jitter}")

        netem_args = ["delay", f"{chosen_delay}ms"]
        if chosen_jitter > 0:
            netem_args.append(f"{chosen_jitter}ms")

        return FaultPlan(
            fault_class="high_latency",
            params={
                "link": link.name,
                "node": link.a.node,
                "ifname": link.a.ifname,
                "peer": link.b.node,
                "delay_ms": chosen_delay,
                "jitter_ms": chosen_jitter,
                "direction": "egress_a",
            },
            apply_steps=[
                CommandStep(
                    argv=["docker", "exec", c_name, "tc", "qdisc", "replace", "dev", link.a.ifname, "root", "netem", *netem_args],
                    description=f"Apply netem {' '.join(netem_args)} on {link.a.node}:{link.a.ifname}",
                )
            ],
            cleanup_steps=[
                CommandStep(
                    argv=["docker", "exec", c_name, "tc", "qdisc", "del", "dev", link.a.ifname, "root"],
                    ignore_substrings=("Cannot delete qdisc", "No such file or directory"),
                    description=f"Remove root qdisc on {link.a.node}:{link.a.ifname}",
                )
            ],
        )

    if scenario == "dns_failure":
        mode = dns_mode or target or rng.choice(["stop_container", "dead_resolver"])
        if mode == "block_udp53":
            raise NotImplementedError(
                "dns_failure mode 'block_udp53' requires iptables inside the dns container. "
                "Use 'stop_container' or 'dead_resolver' for now, or build a custom dns image with iptables."
            )
        dns_host = cfg.hosts["dns"]
        if mode == "stop_container":
            dns_c = cfg.container_name("dns")
            return FaultPlan(
                fault_class="dns_failure",
                params={"mode": "stop_container", "node": "dns", "dns_ip": dns_host.ip_only},
                apply_steps=[
                    CommandStep(
                        argv=["containerlab", "stop", "-t", str(cfg.topology_file), "--node", "dns"],
                        description="Stop dns node via containerlab (preserves veth links)",
                    )
                ],
                cleanup_steps=[
                    CommandStep(
                        argv=["containerlab", "start", "-t", str(cfg.topology_file), "--node", "dns"],
                        description="Start dns node via containerlab",
                    ),
                    CommandStep(
                        argv=["docker", "exec", dns_c, "ip", "addr", "replace", dns_host.ip, "dev", dns_host.ifname],
                        description="Ensure dns IP is configured after start",
                    ),
                    CommandStep(
                        argv=["docker", "exec", dns_c, "ip", "route", "replace", cfg.data_plane_subnet, "via", dns_host.gw, "dev", dns_host.ifname],
                        description="Ensure dns data-plane route is configured after start",
                    ),
                ],
            )
        if mode == "dead_resolver":
            clients = [name for name in sorted(cfg.hosts) if name.startswith("client-")]
            return FaultPlan(
                fault_class="dns_failure",
                params={
                    "mode": "dead_resolver",
                    "clients": clients,
                    "dead_resolver_ip": cfg.dead_resolver_ip,
                    "restored_dns_ip": dns_host.ip_only,
                },
                apply_steps=[
                    _resolv_conf_cmd(
                        cfg.container_name(c),
                        cfg.dead_resolver_ip,
                        f"Point {c} resolver to unreachable {cfg.dead_resolver_ip}",
                    )
                    for c in clients
                ],
                cleanup_steps=[
                    _resolv_conf_cmd(
                        cfg.container_name(c),
                        dns_host.ip_only,
                        f"Restore {c} resolver to {dns_host.ip_only}",
                    )
                    for c in clients
                ],
            )
        raise ValueError(f"Unsupported dns_mode {mode!r}. Valid: stop_container, dead_resolver")

    if scenario == "router_down":
        valid_routers = sorted(cfg.routers.keys())
        if target:
            if target not in valid_routers:
                raise ValueError(f"Unknown router {target!r}. Valid: {', '.join(valid_routers)}")
            chosen = target
        else:
            pool = [r for r in valid_routers if r != "r1"] or valid_routers
            chosen = rng.choice(pool)
        return FaultPlan(
            fault_class="router_down",
            params={
                "node": chosen,
                "note": "Stopping r1 also stops the static service-LAN default gateway in topology_version=1" if chosen == "r1" else None,
            },
            apply_steps=[
                CommandStep(
                    argv=["containerlab", "stop", "-t", str(cfg.topology_file), "--node", chosen],
                    description=f"Stop router {chosen} via containerlab (preserves veth links)",
                )
            ],
            cleanup_steps=[
                CommandStep(
                    argv=["containerlab", "start", "-t", str(cfg.topology_file), "--node", chosen],
                    description=f"Start router {chosen} via containerlab",
                )
            ],
        )

    if scenario == "mtu_mismatch":
        link = _pick_link(cfg.transit_links, rng, target)
        return FaultPlan(
            fault_class="unknown_unseen",
            params={
                "unseen_type": "mtu_mismatch",
                "link": link.name,
                "node_a": link.a.node,
                "ifname_a": link.a.ifname,
                "mtu_a": cfg.mtu_side_a,
                "node_b": link.b.node,
                "ifname_b": link.b.ifname,
                "mtu_b": cfg.mtu_side_b,
            },
            requires_mtu_snapshot=((link.a.node, link.a.ifname), (link.b.node, link.b.ifname)),
            target_mtu_pair=(cfg.mtu_side_a, cfg.mtu_side_b),
        )

    http_c = cfg.container_name("http")
    return FaultPlan(
        fault_class="unknown_unseen",
        params={"unseen_type": "http_block", "node": "http", "port": 80},
        requires_iptables_node="http",
        apply_steps=[
            CommandStep(
                argv=["docker", "exec", http_c, "iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", "80", "-j", "DROP"],
                description="Drop TCP/80 on http container",
            )
        ],
        cleanup_steps=[
            CommandStep(
                argv=["docker", "exec", http_c, "iptables", "-D", "INPUT", "-p", "tcp", "--dport", "80", "-j", "DROP"],
                ignore_substrings=("Bad rule", "No chain/target/match"),
                description="Remove TCP/80 DROP rule on http container",
            )
        ],
    )


def build_cleanup_all_steps(cfg: LabConfig) -> list[CommandStep]:
    steps: list[CommandStep] = []
    for node in [*sorted(cfg.routers.keys()), "dns", "http"]:
        steps.append(
            CommandStep(
                argv=["containerlab", "start", "-t", str(cfg.topology_file), "--node", node],
                ignore_substrings=("already running", "is running"),
                description=f"Ensure node {node} is started",
            )
        )
    for node, ifname in cfg.router_data_interfaces():
        c_name = cfg.container_name(node)
        steps.append(
            CommandStep(
                argv=["docker", "exec", c_name, "tc", "qdisc", "del", "dev", ifname, "root"],
                ignore_substrings=("Cannot delete qdisc", "No such file or directory"),
                description=f"Clear qdisc on {node}:{ifname}",
            )
        )
        steps.append(
            CommandStep(
                argv=["docker", "exec", c_name, "ip", "link", "set", "dev", ifname, "up"],
                description=f"Ensure {node}:{ifname} is UP",
            )
        )
    dns_host = cfg.hosts["dns"]
    dns_c = cfg.container_name("dns")
    steps.append(
        CommandStep(
            argv=["docker", "exec", dns_c, "ip", "addr", "replace", dns_host.ip, "dev", dns_host.ifname],
            description="Ensure dns IP is set",
        )
    )
    steps.append(
        CommandStep(
            argv=["docker", "exec", dns_c, "ip", "route", "replace", cfg.data_plane_subnet, "via", dns_host.gw, "dev", dns_host.ifname],
            description="Ensure dns route is set",
        )
    )
    for name in sorted(cfg.hosts):
        if name.startswith("client-"):
            steps.append(
                _resolv_conf_cmd(
                    cfg.container_name(name),
                    dns_host.ip_only,
                    f"Restore {name} DNS resolver",
                )
            )
    return steps
