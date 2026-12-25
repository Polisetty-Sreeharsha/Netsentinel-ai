from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import ipaddress
import logging
from urllib.parse import urlparse

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from fault_injector.config import load_config
from storage.db import create_db_engine, init_db
from storage.models import (
    Episode,
    Event,
    FeatureWindow,
    InterfaceMetric,
    OspfNeighbor,
    ProbeResult,
)


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("feature_extractor")
FEATURE_VERSION = "v1"


def as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _db_ts(dt: datetime, is_sqlite: bool) -> datetime:
    u = as_utc(dt)
    return u.replace(tzinfo=None) if is_sqlite else u


def _is_ip_http_target(target: str) -> bool:
    host = urlparse(target).hostname or ""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _mean(vals: list[float]) -> float:
    return round(sum(vals) / len(vals), 4) if vals else 0.0


def build_window_features(
    *,
    events: list[Event],
    probes: list[ProbeResult],
    metrics: list[InterfaceMetric],
    ospf_rows: list[OspfNeighbor],
) -> dict[str, float]:
    icmp = [p for p in probes if p.protocol == "icmp"]
    dns = [p for p in probes if p.protocol == "dns"]
    http_ip = [p for p in probes if p.protocol == "http" and _is_ip_http_target(p.target)]
    http_dns = [p for p in probes if p.protocol == "http" and not _is_ip_http_target(p.target)]

    def _succ_rate(items: list[ProbeResult]) -> float:
        return round(sum(1 for x in items if x.success) / len(items), 4) if items else 0.0

    icmp_rtts = [float(p.rtt_ms) for p in icmp if p.rtt_ms is not None]
    icmp_losses = [float(p.loss_pct) for p in icmp if p.loss_pct is not None]
    dns_rtts = [float(p.rtt_ms) for p in dns if p.rtt_ms is not None]
    http_ip_rtts = [float(p.rtt_ms) for p in http_ip if p.rtt_ms is not None]

    err_counts: dict[str, int] = defaultdict(int)
    for p in probes:
        if p.error_type:
            err_counts[p.error_type] += 1

    sev_counts: dict[str, int] = defaultdict(int)
    ospf_adj_cnt = 0
    zebra_cnt = 0
    templates: set[str] = set()
    for ev in events:
        sev_counts[ev.severity] += 1
        templates.add(ev.template_id)
        if "AdjChg" in ev.message or ev.template_id == "FRR-Y05P2-YJVXY" or "nsm_change_state" in ev.message:
            ospf_adj_cnt += 1
        if ev.facility.upper() == "ZEBRA":
            zebra_cnt += 1

    by_iface: dict[tuple[int, int], list[InterfaceMetric]] = defaultdict(list)
    for m in metrics:
        by_iface[(m.device_id, m.interface_id)].append(m)

    delta_in_octets = 0
    delta_out_octets = 0
    delta_in_errors = 0
    delta_out_drops = 0
    if_down_count = 0
    metric_devices: set[int] = set()
    for (dev_id, _iface_id), rows in by_iface.items():
        metric_devices.add(dev_id)
        rows.sort(key=lambda r: as_utc(r.observed_at))
        latest = rows[-1]
        if (latest.oper_state or "").upper() in {"DOWN", "LOWERLAYERDOWN"}:
            if_down_count += 1
        if len(rows) >= 2:
            first = rows[0]
            delta_in_octets += max(0, (latest.in_octets or 0) - (first.in_octets or 0))
            delta_out_octets += max(0, (latest.out_octets or 0) - (first.out_octets or 0))
            delta_in_errors += max(0, (latest.in_errors or 0) - (first.in_errors or 0))
            delta_out_drops += max(0, (latest.out_drops or 0) - (first.out_drops or 0))

    latest_ospf_by_dev_nbr: dict[tuple[int, str], OspfNeighbor] = {}
    ospf_devices: set[int] = set()
    for o in sorted(ospf_rows, key=lambda r: as_utc(r.observed_at)):
        ospf_devices.add(o.device_id)
        latest_ospf_by_dev_nbr[(o.device_id, o.neighbor_id)] = o

    full_per_dev: dict[int, int] = {d: 0 for d in ospf_devices}
    non_full = 0
    for (dev_id, _nbr), o in latest_ospf_by_dev_nbr.items():
        if o.state == "Full":
            full_per_dev[dev_id] = full_per_dev.get(dev_id, 0) + 1
        else:
            non_full += 1

    return {
        "icmp_success_rate": _succ_rate(icmp),
        "icmp_rtt_avg": _mean(icmp_rtts),
        "icmp_rtt_max": max(icmp_rtts) if icmp_rtts else 0.0,
        "icmp_loss_avg": _mean(icmp_losses),
        "icmp_loss_max": max(icmp_losses) if icmp_losses else 0.0,
        "dns_success_rate": _succ_rate(dns),
        "dns_rtt_avg": _mean(dns_rtts),
        "http_ip_success_rate": _succ_rate(http_ip),
        "http_ip_rtt_avg": _mean(http_ip_rtts),
        "http_dns_success_rate": _succ_rate(http_dns),
        "err_partial_loss": float(err_counts["partial_loss"]),
        "err_packet_loss_100": float(err_counts["packet_loss_100"]),
        "err_dns_timeout": float(err_counts["dns_timeout"]),
        "err_dns_resolve_failed": float(err_counts["dns_resolve_failed"]),
        "err_http_timeout": float(err_counts["timeout"]),
        "err_connect_failed": float(err_counts["connect_failed"]),
        "event_total": float(len(events)),
        "event_error": float(sev_counts["error"]),
        "event_warning": float(sev_counts["warning"]),
        "event_notice": float(sev_counts["notice"]),
        "event_unique_templates": float(len(templates)),
        "ospf_adj_changes": float(ospf_adj_cnt),
        "zebra_events": float(zebra_cnt),
        "reporting_router_count": float(len(metric_devices)),
        "if_down_count": float(if_down_count),
        "delta_in_octets": float(delta_in_octets),
        "delta_out_octets": float(delta_out_octets),
        "delta_in_errors": float(delta_in_errors),
        "delta_out_drops": float(delta_out_drops),
        "ospf_reporting_routers": float(len(ospf_devices)),
        "ospf_full_total": float(sum(full_per_dev.values())),
        "ospf_full_min": float(min(full_per_dev.values())) if full_per_dev else 0.0,
        "ospf_non_full_count": float(non_full),
    }


def extract_windows(
    session: Session,
    *,
    window_s: int = 15,
    step_s: int = 5,
    feature_version: str = FEATURE_VERSION,
    replace_existing: bool = True,
    exclude_splits: set[str] | None = None,
) -> int:
    is_sqlite = session.bind is not None and session.bind.dialect.name == "sqlite"
    if replace_existing:
        session.execute(delete(FeatureWindow).where(FeatureWindow.feature_version == feature_version))
        session.commit()

    stmt = select(Episode).where(Episode.status == "completed").order_by(Episode.started_at)
    episodes = session.scalars(stmt).all()
    win_td = timedelta(seconds=window_s)
    step_td = timedelta(seconds=step_s)
    created = 0

    for ep in episodes:
        if exclude_splits and ep.split_tag in exclude_splits:
            continue
        if ep.ended_at is None:
            continue
        ep_start = as_utc(ep.started_at)
        ep_end = as_utc(ep.ended_at)
        f_start = as_utc(ep.fault_started_at) if ep.fault_started_at else None
        f_end = as_utc(ep.fault_ended_at) if ep.fault_ended_at else None

        lo, hi = _db_ts(ep_start, is_sqlite), _db_ts(ep_end, is_sqlite)
        ep_events = session.scalars(select(Event).where(Event.observed_at >= lo, Event.observed_at <= hi)).all()
        ep_probes = session.scalars(select(ProbeResult).where(ProbeResult.observed_at >= lo, ProbeResult.observed_at <= hi)).all()
        ep_metrics = session.scalars(select(InterfaceMetric).where(InterfaceMetric.observed_at >= lo, InterfaceMetric.observed_at <= hi)).all()
        ep_ospf = session.scalars(select(OspfNeighbor).where(OspfNeighbor.observed_at >= lo, OspfNeighbor.observed_at <= hi)).all()

        if not ep_probes and not ep_metrics:
            continue

        ws = ep_start
        while ws + win_td <= ep_end:
            we = ws + win_td
            label: str | None = None
            if f_start is None or f_end is None:
                label = "healthy"
            elif we <= f_start:
                label = "healthy"
            elif ws >= f_start and we <= f_end:
                label = ep.fault_class

            if label is not None:
                w_events = [x for x in ep_events if ws <= as_utc(x.observed_at) <= we]
                w_probes = [x for x in ep_probes if ws <= as_utc(x.observed_at) <= we]
                w_metrics = [x for x in ep_metrics if ws <= as_utc(x.observed_at) <= we]
                w_ospf = [x for x in ep_ospf if ws <= as_utc(x.observed_at) <= we]
                if w_probes or w_metrics:
                    feats = build_window_features(
                        events=w_events,
                        probes=w_probes,
                        metrics=w_metrics,
                        ospf_rows=w_ospf,
                    )
                    session.add(
                        FeatureWindow(
                            episode_id=ep.id,
                            window_start=ws,
                            feature_version=feature_version,
                            features_json=feats,
                            label=label,
                        )
                    )
                    created += 1
            ws += step_td

    session.commit()
    return created


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract labeled feature windows from NetSentinel DB")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--database-url", default=None)
    parser.add_argument("--window-s", type=int, default=15)
    parser.add_argument("--step-s", type=int, default=5)
    parser.add_argument("--feature-version", default=FEATURE_VERSION)
    args = parser.parse_args()

    _ = load_config(args.config)
    engine = create_db_engine(args.database_url)
    sf = init_db(engine)
    with sf() as session:
        count = extract_windows(
            session,
            window_s=args.window_s,
            step_s=args.step_s,
            feature_version=args.feature_version,
        )
    logger.info("Extracted %d feature windows (version=%s)", count, args.feature_version)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
