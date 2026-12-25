from __future__ import annotations

import ipaddress
import json
from pathlib import Path

from collectors.counter_poller import parse_ip_link_json, parse_ospf_neighbors_json
from collectors.probe_runner import parse_curl_output, parse_dig_output, parse_ping_output
from fault_injector.config import load_config
from normalizer.frr_parser import parse_frr_line
from sqlalchemy import func, select
from storage.db import create_db_engine, init_db
from storage.models import Device, Interface, Link
from storage.seed import seed_topology


def test_parse_frr_line_with_xref_and_interface() -> None:
    line = (
        "2026/12/25 17:23:52.476 notifications: OSPF: [Y05P2-YJVXY] "
        "AdjChg: Nbr 2.2.2.2, NbrIP 10.255.0.2 (default) on eth1:10.255.0.1: "
        "ExStart -> Exchange (NegotiationDone)"
    )
    parsed = parse_frr_line(line)
    assert parsed is not None
    assert parsed.severity == "notice"
    assert parsed.facility == "OSPF"
    assert parsed.template_id == "FRR-Y05P2-YJVXY"
    assert parsed.interface_name == "eth1"
    assert parsed.observed_at.tzinfo is not None


def test_parse_frr_line_without_xref_gets_fallback_id() -> None:
    line = "2026/12/25 17:24:00.001 warnings: ZEBRA: interface eth2 went down"
    parsed = parse_frr_line(line)
    assert parsed is not None
    assert parsed.severity == "warning"
    assert parsed.facility == "ZEBRA"
    assert parsed.template_id.startswith("GEN-")
    assert parsed.interface_name == "eth2"


def test_parse_ping_ok_and_total_loss() -> None:
    ok_out = (
        "PING 10.20.0.20 (10.20.0.20) 56(84) bytes of data.\n"
        "3 packets transmitted, 3 received, 0% packet loss, time 405ms\n"
        "rtt min/avg/max/mdev = 0.120/0.250/0.410/0.090 ms\n"
    )
    assert parse_ping_output(ok_out, 0) == (True, 0.25, 0.0, None)

    fail_out = "3 packets transmitted, 0 received, 100% packet loss, time 2040ms\n"
    assert parse_ping_output(fail_out, 1) == (False, None, 100.0, "packet_loss_100")


def test_parse_dig_ok_and_timeout() -> None:
    dig_ok = (
        ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1234\n"
        ";; ANSWER SECTION:\n"
        "http.netsentinel.local. 0 IN A 10.20.0.20\n"
        ";; Query time: 2 msec\n"
    )
    assert parse_dig_output(dig_ok, 0, "10.20.0.20") == (True, 2.0, None)
    assert parse_dig_output(";; connection timed out; no servers could be reached", 9, "10.20.0.20") == (
        False,
        None,
        "dns_timeout",
    )


def test_parse_curl_codes() -> None:
    assert parse_curl_output("200 0.0125", 0) == (True, 12.5, None)
    assert parse_curl_output("000 0.0050", 6) == (False, 5.0, "dns_resolve_failed")
    assert parse_curl_output("000 2.0000", 28) == (False, 2000.0, "timeout")


def test_parse_ip_link_json() -> None:
    payload = json.dumps(
        [
            {
                "ifname": "eth1",
                "mtu": 9500,
                "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
                "operstate": "UP",
                "stats64": {
                    "rx": {"bytes": 4666, "errors": 0},
                    "tx": {"bytes": 5126, "dropped": 1},
                },
            },
            {"ifname": "lo", "mtu": 65536, "flags": ["UP"], "operstate": "UNKNOWN"},
        ]
    )
    rows = parse_ip_link_json(payload, {"eth1"})
    assert len(rows) == 1
    assert rows[0]["mtu"] == 9500
    assert rows[0]["out_drops"] == 1


def test_parse_ospf_neighbors_json() -> None:
    payload = json.dumps(
        {
            "neighbors": {
                "2.2.2.2": [
                    {
                        "nbrState": "Full/DR",
                        "ifaceName": "eth1:10.255.0.1",
                        "address": "10.255.0.2",
                    }
                ]
            }
        }
    )
    subnets = [(ipaddress.ip_network("10.255.0.0/30"), "eth1")]
    rows = parse_ospf_neighbors_json(payload, subnets)
    assert rows == [{"neighbor_id": "2.2.2.2", "ifname": "eth1", "state": "Full"}]


def test_seed_topology_sqlite_tmp(tmp_path: Path) -> None:
    cfg = load_config("config.yaml")
    db_file = tmp_path / "test.db"
    engine = create_db_engine(f"sqlite:///{db_file}")
    sf = init_db(engine)
    with sf() as session:
        counts = seed_topology(session, cfg)
        assert counts["devices"] == 8
        assert counts["links"] == 8
        assert session.scalar(select(func.count(Device.id))) == 8
        assert session.scalar(select(func.count(Link.id))) == 8
        assert session.scalar(select(func.count(Interface.id))) >= 16
