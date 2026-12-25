from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from features.extractor import as_utc, build_window_features, extract_windows
from ml.train import split_episode_ids, train_and_evaluate
from storage.db import create_db_engine, init_db
from storage.models import Device, Episode, Event, Interface, InterfaceMetric, OspfNeighbor, ProbeResult


def test_as_utc_normalizes_naive_sqlite_dt() -> None:
    naive = datetime(2026, 12, 25, 14, 4, 40)
    assert as_utc(naive).tzinfo == timezone.utc


def test_build_window_features_splits_http_ip_vs_dns() -> None:
    t0 = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
    probes = [
        ProbeResult(source_id=1, target="10.20.0.20", protocol="icmp", observed_at=t0, success=True, rtt_ms=0.5, loss_pct=0.0),
        ProbeResult(source_id=1, target="http.netsentinel.local", protocol="dns", observed_at=t0, success=False, rtt_ms=None, error_type="dns_timeout"),
        ProbeResult(source_id=1, target="http://10.20.0.20/", protocol="http", observed_at=t0, success=True, rtt_ms=4.0),
        ProbeResult(source_id=1, target="http://http.netsentinel.local/", protocol="http", observed_at=t0, success=False, rtt_ms=None, error_type="dns_resolve_failed"),
    ]
    metrics = [
        InterfaceMetric(device_id=1, interface_id=1, observed_at=t0, in_octets=100, out_octets=200, in_errors=0, out_drops=0, oper_state="UP"),
        InterfaceMetric(device_id=1, interface_id=1, observed_at=t0 + timedelta(seconds=5), in_octets=150, out_octets=290, in_errors=1, out_drops=2, oper_state="DOWN"),
    ]
    events = [
        Event(device_id=1, interface_id=1, observed_at=t0, severity="notice", facility="OSPF", template_id="FRR-Y05P2-YJVXY", message="AdjChg: Full -> Down"),
    ]
    ospf = [
        OspfNeighbor(device_id=1, neighbor_id="2.2.2.2", interface_id=1, state="Down", observed_at=t0),
    ]
    f = build_window_features(events=events, probes=probes, metrics=metrics, ospf_rows=ospf)
    assert f["http_ip_success_rate"] == 1.0
    assert f["http_dns_success_rate"] == 0.0
    assert f["dns_success_rate"] == 0.0
    assert f["if_down_count"] == 1.0
    assert f["delta_in_octets"] == 50.0
    assert f["ospf_adj_changes"] == 1.0
    assert f["ospf_non_full_count"] == 1.0


def test_split_episode_ids_no_leakage() -> None:
    tags = {"e1": "train", "e2": "val", "e3": "param_holdout"}
    classes = {"e1": "packet_loss", "e2": "packet_loss", "e3": "packet_loss"}
    tr, va, ho = split_episode_ids(tags, classes)
    assert tr == {"e1"}
    assert va == {"e2"}
    assert ho == {"param_holdout": {"e3"}}
    assert not (tr & va)


def test_extract_and_train_end_to_end(tmp_path: Path) -> None:
    engine = create_db_engine(f"sqlite:///{tmp_path / 'ml.db'}")
    sf = init_db(engine)
    t0 = datetime(2026, 12, 25, 10, 0, 0, tzinfo=timezone.utc)
    with sf() as s:
        d = Device(name="r1", role="router", router_id="1.1.1.1", topology_version=1)
        c = Device(name="client-a", role="client", topology_version=1)
        s.add_all([d, c])
        s.flush()
        iface = Interface(device_id=d.id, name="eth1", ip="10.255.0.1/30")
        s.add(iface)
        s.flush()

        for i, (eid, fcls, split) in enumerate([
            ("ep_h1", "healthy", "train"),
            ("ep_h2", "healthy", "val"),
            ("ep_d1", "dns_failure", "train"),
            ("ep_d2", "dns_failure", "val"),
        ]):
            start = t0 + timedelta(minutes=i * 5)
            f_start = None if fcls == "healthy" else start + timedelta(seconds=15)
            f_end = None if fcls == "healthy" else start + timedelta(seconds=35)
            end = start + timedelta(seconds=40)
            s.add(Episode(
                id=eid, scenario=fcls, fault_class=fcls, split_tag=split,
                params_json={}, started_at=start, fault_started_at=f_start,
                fault_ended_at=f_end, ended_at=end, status="completed",
            ))
            for sec in range(0, 40, 5):
                ts = start + timedelta(seconds=sec)
                dns_ok = not (fcls == "dns_failure" and sec >= 15 and sec <= 35)
                s.add(ProbeResult(source_id=c.id, target="10.20.0.20", protocol="icmp", observed_at=ts, success=True, rtt_ms=0.2, loss_pct=0.0))
                s.add(ProbeResult(source_id=c.id, target="http.netsentinel.local", protocol="dns", observed_at=ts, success=dns_ok, rtt_ms=1.0 if dns_ok else None))
                s.add(InterfaceMetric(device_id=d.id, interface_id=iface.id, observed_at=ts, in_octets=sec * 10, out_octets=sec * 10, in_errors=0, out_drops=0, oper_state="UP"))
        s.commit()

        n = extract_windows(s, window_s=15, step_s=5)
        assert n >= 8
        summary = train_and_evaluate(s, artifacts_dir=tmp_path / "artifacts")
        assert summary["val_macro_f1"] == 1.0
