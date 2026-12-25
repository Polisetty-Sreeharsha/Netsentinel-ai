from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

from fastapi.testclient import TestClient

from api.app import create_app
from engine.incidents import process_prediction
from storage.db import create_db_engine, init_db
from storage.models import (
    Device,
    Event,
    FeatureWindow,
    Interface,
    InterfaceMetric,
    Link,
    ModelRecord,
    OspfNeighbor,
    Prediction,
    ProbeResult,
)


def _make_client(tmp_path: Path) -> tuple[TestClient, int]:
    db_path = tmp_path / "api_test.db"
    db_url = f"sqlite:///{db_path}"
    sf = init_db(create_db_engine(db_url))
    t0 = datetime(2026, 12, 25, 18, 0, 0, tzinfo=timezone.utc)

    art_joblib = tmp_path / "rf_test.joblib"
    art_joblib.write_bytes(b"stub")
    art_metrics = tmp_path / "rf_test.metrics.json"
    art_metrics.write_text(json.dumps({
        "best_model": "random_forest",
        "candidates": {"random_forest": {"macro_f1": 0.875, "weighted_f1": 0.925, "labels": ["healthy", "router_down"], "report": {}, "confusion_matrix": [[5, 0], [0, 3]]}},
    }), encoding="utf-8")

    with sf() as s:
        r1 = Device(name="r1", role="router", router_id="1.1.1.1", topology_version=1)
        r3 = Device(name="r3", role="router", router_id="3.3.3.3", topology_version=1)
        ca = Device(name="client-a", role="client", topology_version=1)
        s.add_all([r1, r3, ca])
        s.flush()
        if1 = Interface(device_id=r1.id, name="eth2", ip="10.255.0.5/30")
        if3 = Interface(device_id=r3.id, name="eth1", ip="10.255.0.6/30")
        s.add_all([if1, if3])
        s.flush()
        s.add(Link(name="r1-r3", endpoint_a_if=if1.id, endpoint_b_if=if3.id, topology_version=1))
        s.add(InterfaceMetric(device_id=r1.id, interface_id=if1.id, observed_at=t0, oper_state="UP"))
        s.add(OspfNeighbor(device_id=r1.id, neighbor_id="2.2.2.2", state="Full", observed_at=t0))
        ev = Event(device_id=r1.id, observed_at=t0, severity="notice", facility="OSPF", template_id="FRR-1", message="AdjChg: Full -> Down")
        pr = ProbeResult(source_id=ca.id, target="10.20.0.20", protocol="icmp", observed_at=t0, success=False, error_type="timeout")
        s.add_all([ev, pr])
        fw = FeatureWindow(episode_id=None, window_start=t0, feature_version="v1", features_json={}, label=None)
        s.add(fw)
        s.flush()
        s.add(Prediction(window_id=fw.id, model_version="rf_test", predicted_class="router_down", probabilities_json={"router_down": 0.91}))
        s.add(ModelRecord(version="rf_test", algorithm="random_forest", artifact_path=str(art_joblib), trained_at=t0))
        s.commit()

        inc, _act, _st = process_prediction(
            s, observed_at=t0, predicted_class="router_down", confidence=0.91,
            features={"reporting_router_count": 1.0, "if_down_count": 0.0, "ospf_non_full_count": 0.0, "icmp_loss_max": 100.0,
                      "icmp_success_rate": 0.0, "dns_success_rate": 1.0, "http_ip_success_rate": 0.0, "http_dns_success_rate": 0.0},
            events=[ev], probes=[pr],
            candidates=[{"node_id": r3.id, "device_name": "r3", "role": "router", "score": 12.0, "term_breakdown": {"missing_telemetry": 5.0}, "rank": 1}],
            healthy_streak=0, expected_routers=2,
        )
        inc_id = inc.id
    return TestClient(create_app(database_url=db_url)), inc_id


def test_dashboard_and_health(tmp_path: Path) -> None:
    client, inc_id = _make_client(tmp_path)
    assert client.get("/").status_code == 200
    h = client.get("/api/health").json()
    assert h["ok"] is True and h["incidents_active"] == 1 and h["active_incident_id"] == inc_id
    assert h["model"]["macro_f1"] == 0.875


def test_topology_includes_rca_overlay(tmp_path: Path) -> None:
    client, _inc_id = _make_client(tmp_path)
    topo = client.get("/api/topology").json()
    by_name = {n["name"]: n for n in topo["nodes"]}
    assert by_name["r3"]["status"] == "down"
    assert by_name["r3"]["rca_rank"] == 1 and by_name["r3"]["rca_score"] == 12.0
    assert len(topo["links"]) == 1


def test_incident_detail_and_transitions(tmp_path: Path) -> None:
    client, inc_id = _make_client(tmp_path)
    detail = client.get(f"/api/incidents/{inc_id}").json()
    assert detail["candidates"][0]["device_name"] == "r3"
    assert len(detail["events"]) == 1 and len(detail["probes"]) == 1

    r = client.post(f"/api/incidents/{inc_id}/transition", json={"to_status": "acknowledged", "actor": "sree", "note": "checking r3"})
    assert r.status_code == 200 and r.json()["status"] == "acknowledged"
    assert client.post(f"/api/incidents/{inc_id}/transition", json={"to_status": "closed"}).status_code == 200
    assert client.post(f"/api/incidents/{inc_id}/transition", json={"to_status": "open"}).status_code == 400
    assert client.post("/api/incidents/9999/transition", json={"to_status": "closed"}).status_code == 404
    assert client.get("/api/models").json()["models"][0]["version"] == "rf_test"


def test_model_metrics_algorithm_schema_fallback(tmp_path: Path) -> None:
    db_path = tmp_path / "alg_schema.db"
    db_url = f"sqlite:///{db_path}"
    sf = init_db(create_db_engine(db_url))
    t0 = datetime(2026, 12, 25, 18, 7, 17, tzinfo=timezone.utc)
    metrics_payload = {
        "version": "rf_alg",
        "algorithm": "random_forest",
        "val_macro_f1": 0.875,
        "val_weighted_f1": 0.925,
        "candidates": {
            "random_forest": {
                "macro_f1": 0.875,
                "weighted_f1": 0.925,
                "labels": ["healthy", "link_down"],
                "report": {},
                "confusion_matrix": [[4, 0], [0, 2]],
            }
        },
    }
    with sf() as s:
        s.add(
            ModelRecord(
                version="rf_alg",
                algorithm="random_forest",
                artifact_path=str(tmp_path / "missing.joblib"),
                metrics_json=metrics_payload,
                trained_at=t0,
            )
        )
        s.commit()
    client = TestClient(create_app(database_url=db_url))
    h = client.get("/api/health").json()
    assert h["model"]["macro_f1"] == 0.875
    m = client.get("/api/models").json()["models"][0]
    assert m["metrics"]["best_model"] == "random_forest"
    assert m["metrics"]["candidates"]["random_forest"]["confusion_matrix"] == [[4, 0], [0, 2]]
