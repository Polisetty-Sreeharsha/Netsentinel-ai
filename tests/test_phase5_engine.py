from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from engine.incidents import is_probe_verified_healthy, process_prediction, transition_incident
from engine.topology_rca import rank_root_causes
from storage.db import create_db_engine, init_db
from storage.models import (
    Device,
    Event,
    Interface,
    InterfaceMetric,
    Link,
    OspfNeighbor,
    ProbeResult,
)


def _seed_mini_mesh(session):
    r1 = Device(name="r1", role="router", router_id="1.1.1.1", topology_version=1)
    r2 = Device(name="r2", role="router", router_id="2.2.2.2", topology_version=1)
    r3 = Device(name="r3", role="router", router_id="3.3.3.3", topology_version=1)
    dns = Device(name="dns", role="dns", topology_version=1)
    ca = Device(name="client-a", role="client", topology_version=1)
    session.add_all([r1, r2, r3, dns, ca])
    session.flush()

    if_r1_r2 = Interface(device_id=r1.id, name="eth1", ip="10.255.0.1/30")
    if_r2_r1 = Interface(device_id=r2.id, name="eth1", ip="10.255.0.2/30")
    if_r1_r3 = Interface(device_id=r1.id, name="eth2", ip="10.255.0.5/30")
    if_r3_r1 = Interface(device_id=r3.id, name="eth1", ip="10.255.0.6/30")
    if_r2_r3 = Interface(device_id=r2.id, name="eth2", ip="10.255.0.9/30")
    if_r3_r2 = Interface(device_id=r3.id, name="eth2", ip="10.255.0.10/30")
    if_r1_lan = Interface(device_id=r1.id, name="eth4", ip="10.20.0.1/24")
    if_dns = Interface(device_id=dns.id, name="eth1", ip="10.20.0.10/24")
    if_r3_ca = Interface(device_id=r3.id, name="eth4", ip="10.10.10.1/24")
    if_ca = Interface(device_id=ca.id, name="eth1", ip="10.10.10.10/24")
    session.add_all([if_r1_r2, if_r2_r1, if_r1_r3, if_r3_r1, if_r2_r3, if_r3_r2, if_r1_lan, if_dns, if_r3_ca, if_ca])
    session.flush()
    session.add_all([
        Link(name="r1-r2", endpoint_a_if=if_r1_r2.id, endpoint_b_if=if_r2_r1.id, topology_version=1),
        Link(name="r1-r3", endpoint_a_if=if_r1_r3.id, endpoint_b_if=if_r3_r1.id, topology_version=1),
        Link(name="r2-r3", endpoint_a_if=if_r2_r3.id, endpoint_b_if=if_r3_r2.id, topology_version=1),
        Link(name="r3-client-a", endpoint_a_if=if_r3_ca.id, endpoint_b_if=if_ca.id, topology_version=1),
    ])
    session.commit()
    return r1, r2, r3, dns, ca, if_r1_r2, if_r1_r3, if_r2_r1


def test_rca_ranks_missing_router_first(tmp_path: Path) -> None:
    sf = init_db(create_db_engine(f"sqlite:///{tmp_path / 'rca1.db'}"))
    t0 = datetime(2026, 12, 25, 18, 0, 0, tzinfo=timezone.utc)
    with sf() as s:
        r1, r2, r3, _dns, _ca, if12, _if13, if21 = _seed_mini_mesh(s)
        metrics = [
            InterfaceMetric(device_id=r1.id, interface_id=if12.id, observed_at=t0, oper_state="UP"),
            InterfaceMetric(device_id=r2.id, interface_id=if21.id, observed_at=t0, oper_state="UP"),
        ]
        ospf = [
            OspfNeighbor(device_id=r1.id, neighbor_id="2.2.2.2", state="Full", observed_at=t0),
            OspfNeighbor(device_id=r2.id, neighbor_id="1.1.1.1", state="Full", observed_at=t0),
        ]
        ranked = rank_root_causes(s, events=[], probes=[], metrics=metrics, ospf_rows=ospf)
        assert ranked[0]["device_name"] == "r3"
        assert "missing_telemetry" in ranked[0]["term_breakdown"]
        assert "ospf_peer_missing" in ranked[0]["term_breakdown"]


def test_rca_ranks_dns_service_first(tmp_path: Path) -> None:
    sf = init_db(create_db_engine(f"sqlite:///{tmp_path / 'rca2.db'}"))
    t0 = datetime(2026, 12, 25, 18, 0, 0, tzinfo=timezone.utc)
    with sf() as s:
        r1, r2, r3, _dns, ca, if12, if13, if21 = _seed_mini_mesh(s)
        probes = [
            ProbeResult(source_id=ca.id, target="http.netsentinel.local", protocol="dns", observed_at=t0, success=False, error_type="dns_timeout"),
            ProbeResult(source_id=ca.id, target="http://http.netsentinel.local/", protocol="http", observed_at=t0, success=False, error_type="dns_resolve_failed"),
        ]
        metrics = [
            InterfaceMetric(device_id=r1.id, interface_id=if12.id, observed_at=t0, oper_state="UP"),
            InterfaceMetric(device_id=r2.id, interface_id=if21.id, observed_at=t0, oper_state="UP"),
            InterfaceMetric(device_id=r3.id, interface_id=if13.id, observed_at=t0, oper_state="UP"),
        ]
        ranked = rank_root_causes(s, events=[], probes=probes, metrics=metrics, ospf_rows=[])
        assert ranked[0]["device_name"] == "dns"


def test_incident_correlation_and_probe_verified_recovery(tmp_path: Path) -> None:
    sf = init_db(create_db_engine(f"sqlite:///{tmp_path / 'inc.db'}"))
    t0 = datetime(2026, 12, 25, 18, 0, 0, tzinfo=timezone.utc)
    bad_feats = {"reporting_router_count": 3.0, "if_down_count": 0.0, "ospf_non_full_count": 0.0, "icmp_loss_max": 100.0,
                 "icmp_success_rate": 0.5, "dns_success_rate": 1.0, "http_ip_success_rate": 0.5, "http_dns_success_rate": 0.5}
    good_feats = {"reporting_router_count": 3.0, "if_down_count": 0.0, "ospf_non_full_count": 0.0, "icmp_loss_max": 0.0,
                  "icmp_success_rate": 1.0, "dns_success_rate": 1.0, "http_ip_success_rate": 1.0, "http_dns_success_rate": 1.0}
    assert not is_probe_verified_healthy(bad_feats, expected_routers=3)
    assert is_probe_verified_healthy(good_feats, expected_routers=3)

    with sf() as s:
        r1, _r2, r3, _dns, _ca, _a, _b, _c = _seed_mini_mesh(s)
        cands = [{"node_id": r3.id, "device_name": "r3", "role": "router", "score": 9.0, "term_breakdown": {"missing_telemetry": 5.0}, "rank": 1}]
        ev = Event(device_id=r1.id, observed_at=t0, severity="notice", facility="OSPF", template_id="FRR-Y05P2-YJVXY", message="AdjChg: Full -> Down")
        s.add(ev); s.commit()

        inc1, act1, st = process_prediction(s, observed_at=t0, predicted_class="router_down", confidence=0.9,
                                            features=bad_feats, events=[ev], probes=[], candidates=cands,
                                            healthy_streak=0, expected_routers=3)
        inc2, act2, st = process_prediction(s, observed_at=t0 + timedelta(seconds=5), predicted_class="packet_loss", confidence=0.7,
                                            features=bad_feats, events=[ev], probes=[], candidates=cands,
                                            healthy_streak=st, expected_routers=3)
        assert act1 == "opened" and act2 == "updated" and inc1.id == inc2.id and inc2.severity == "critical"

        # Healthy ML label while probes still fail MUST stay open.
        _inc3, act3, st = process_prediction(s, observed_at=t0 + timedelta(seconds=10), predicted_class="healthy", confidence=0.95,
                                             features=bad_feats, events=[], probes=[], candidates=[],
                                             healthy_streak=st, expected_routers=3)
        assert act3 == "recovery_blocked_by_probes" and st == 0

        # Two clean healthy windows with passing probes resolve it.
        _inc4, act4, st = process_prediction(s, observed_at=t0 + timedelta(seconds=15), predicted_class="healthy", confidence=0.99,
                                             features=good_feats, events=[], probes=[], candidates=[],
                                             healthy_streak=st, expected_routers=3)
        assert act4 == "verifying_recovery" and st == 1
        inc5, act5, st = process_prediction(s, observed_at=t0 + timedelta(seconds=20), predicted_class="healthy", confidence=0.99,
                                            features=good_feats, events=[], probes=[], candidates=[],
                                            healthy_streak=st, expected_routers=3)
        assert act5 == "resolved" and inc5.status == "resolved"

        transition_incident(s, incident_id=inc5.id, to_status="closed", actor="operator", note="verified")
        with pytest.raises(ValueError):
            transition_incident(s, incident_id=inc5.id, to_status="open", actor="operator")


def test_inference_warmup_skips_missing_metrics(tmp_path: Path) -> None:
    from engine.inference import evaluate_window

    sf = init_db(create_db_engine(f"sqlite:///{tmp_path / 'warmup.db'}"))
    t0 = datetime(2026, 12, 25, 18, 40, 0, tzinfo=timezone.utc)
    with sf() as s:
        _r1, _r2, _r3, _dns, ca, _a, _b, _c = _seed_mini_mesh(s)
        s.add(ProbeResult(source_id=ca.id, target="10.20.0.20", protocol="icmp", observed_at=t0, success=True, rtt_ms=0.2))
        s.commit()
        res = evaluate_window(
            s,
            {"version": "stub", "feature_names": [], "model": None},
            window_start=t0 - timedelta(seconds=5),
            window_end=t0 + timedelta(seconds=5),
            expected_routers=3,
            topology_version=1,
            healthy_streak=0,
            require_metrics=True,
        )
        assert res["skipped"] is True
        assert res["skip_reason"] == "warmup_missing_stream"
        assert res["has_probes"] is True and res["has_metrics"] is False
