from __future__ import annotations

import random

import pytest

from fault_injector.config import load_config
from fault_injector.scenarios import build_fault_plan, parse_mtu


def test_load_config_reads_all_links() -> None:
    cfg = load_config("config.yaml")
    assert cfg.lab_name == "netsentinel"
    assert len(cfg.transit_links) == 6
    assert len(cfg.client_links()) == 2
    assert len(cfg.all_faultable_links()) == 8


def test_parse_mtu_from_ip_link_output() -> None:
    sample = "64: eth1@if63: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9500 qdisc noqueue state UP"
    assert parse_mtu(sample) == 9500


def test_packet_loss_holdout_range() -> None:
    cfg = load_config("config.yaml")
    rng = random.Random(42)
    plan = build_fault_plan(cfg, "packet_loss", rng, split_tag="param_holdout", target="r1-r3")
    assert plan.params["loss_pct"] in {35, 40}
    assert "tc" in plan.apply_steps[0].argv
    assert "del" in plan.cleanup_steps[0].argv


def test_high_latency_train_range() -> None:
    cfg = load_config("config.yaml")
    rng = random.Random(7)
    plan = build_fault_plan(cfg, "high_latency", rng, split_tag="train", target="r1-r2")
    assert plan.params["delay_ms"] in {100, 200, 300, 400}
    assert 0 <= plan.params["jitter_ms"] <= 50


def test_router_down_uses_containerlab_stop_start() -> None:
    cfg = load_config("config.yaml")
    plan = build_fault_plan(cfg, "router_down", random.Random(1), target="r2")
    assert plan.apply_steps[0].argv[:2] == ["containerlab", "stop"]
    assert plan.cleanup_steps[0].argv[:2] == ["containerlab", "start"]


def test_dns_block_udp53_rejected_cleanly() -> None:
    cfg = load_config("config.yaml")
    with pytest.raises(NotImplementedError):
        build_fault_plan(cfg, "dns_failure", random.Random(1), dns_mode="block_udp53")


def test_dns_stop_restores_ip_and_route() -> None:
    cfg = load_config("config.yaml")
    plan = build_fault_plan(cfg, "dns_failure", random.Random(1), dns_mode="stop_container")
    descs = [s.description for s in plan.cleanup_steps]
    assert any("ip" in d.lower() for d in descs)
    assert any("route" in d.lower() for d in descs)


def test_mtu_mismatch_requests_snapshot() -> None:
    cfg = load_config("config.yaml")
    plan = build_fault_plan(cfg, "mtu_mismatch", random.Random(3), target="r1-r2")
    assert plan.fault_class == "unknown_unseen"
    assert plan.requires_mtu_snapshot == (("r1", "eth1"), ("r2", "eth1"))
