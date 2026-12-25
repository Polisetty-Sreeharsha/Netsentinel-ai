from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import logging
import re
import signal
import subprocess
import time

from collectors.common import load_device_and_interface_maps, read_active_episode_id, utc_now
from fault_injector.config import LabConfig, load_config
from storage.db import create_db_engine, init_db
from storage.models import ProbeResult
from storage.seed import seed_topology


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("probe_runner")

_PING_LOSS_RE = re.compile(r"(\d+(?:\.\d+)?)%\s+packet loss")
_PING_RTT_RE = re.compile(r"=\s*[\d.]+/([\d.]+)/[\d.]+/[\d.]+\s*ms")
_DIG_STATUS_RE = re.compile(r"status:\s*([A-Z]+)")
_DIG_TIME_RE = re.compile(r"Query time:\s*(\d+)\s*msec")


@dataclass(frozen=True)
class ProbeSpec:
    source: str
    target: str
    protocol: str
    expected_ip: str | None = None


def parse_ping_output(stdout: str, returncode: int) -> tuple[bool, float | None, float | None, str | None]:
    loss_match = _PING_LOSS_RE.search(stdout)
    rtt_match = _PING_RTT_RE.search(stdout)
    loss_pct = float(loss_match.group(1)) if loss_match else (100.0 if returncode != 0 else None)
    rtt_ms = float(rtt_match.group(1)) if rtt_match else None
    if returncode == 0 and (loss_pct is None or loss_pct < 100.0):
        err = "partial_loss" if (loss_pct is not None and loss_pct > 0.0) else None
        return True, rtt_ms, loss_pct, err
    if loss_pct == 100.0:
        return False, None, 100.0, "packet_loss_100"
    return False, None, loss_pct, f"ping_rc_{returncode}"


def parse_dig_output(stdout: str, returncode: int, expected_ip: str) -> tuple[bool, float | None, str | None]:
    status_m = _DIG_STATUS_RE.search(stdout)
    time_m = _DIG_TIME_RE.search(stdout)
    rtt_ms = float(time_m.group(1)) if time_m else None
    if "timed out" in stdout.lower() or "no servers could be reached" in stdout.lower():
        return False, rtt_ms, "dns_timeout"
    if status_m:
        status = status_m.group(1)
        if status == "NOERROR" and expected_ip in stdout:
            return True, rtt_ms, None
        if status == "NOERROR":
            return False, rtt_ms, "dns_wrong_answer"
        return False, rtt_ms, f"dns_{status.lower()}"
    if returncode != 0:
        return False, rtt_ms, f"dig_rc_{returncode}"
    return False, rtt_ms, "dns_parse_error"


def parse_curl_output(stdout: str, returncode: int) -> tuple[bool, float | None, str | None]:
    parts = stdout.strip().split()
    http_code = int(parts[0]) if parts and parts[0].isdigit() else None
    rtt_ms = None
    if len(parts) >= 2:
        try:
            rtt_ms = round(float(parts[1]) * 1000.0, 3)
        except ValueError:
            rtt_ms = None

    if returncode == 0 and http_code is not None and 200 <= http_code < 400:
        return True, rtt_ms, None
    if returncode == 6:
        return False, rtt_ms, "dns_resolve_failed"
    if returncode == 7:
        return False, rtt_ms, "connect_failed"
    if returncode == 28:
        return False, rtt_ms, "timeout"
    if returncode == 52:
        return False, rtt_ms, "empty_reply"
    if http_code is not None and http_code >= 400:
        return False, rtt_ms, f"http_{http_code}"
    return False, rtt_ms, f"curl_rc_{returncode}"


def build_probe_specs(cfg: LabConfig) -> list[ProbeSpec]:
    clients = [name for name in sorted(cfg.hosts) if name.startswith("client-")]
    dns_host = cfg.hosts["dns"]
    http_host = cfg.hosts["http"]
    http_domain = http_host.domain or "http.netsentinel.local"

    specs: list[ProbeSpec] = []
    for client in clients:
        for other in clients:
            if other != client:
                specs.append(ProbeSpec(source=client, target=cfg.hosts[other].ip_only, protocol="icmp"))
        specs.append(ProbeSpec(source=client, target=dns_host.ip_only, protocol="icmp"))
        specs.append(ProbeSpec(source=client, target=http_host.ip_only, protocol="icmp"))
        specs.append(ProbeSpec(source=client, target=http_domain, protocol="dns", expected_ip=http_host.ip_only))
        specs.append(ProbeSpec(source=client, target=f"http://{http_domain}/", protocol="http"))
        specs.append(ProbeSpec(source=client, target=f"http://{http_host.ip_only}/", protocol="http"))
    return specs


def _execute_probe(
    cfg: LabConfig,
    spec: ProbeSpec,
    dev_map: dict[str, int],
    episode_id: str | None,
) -> ProbeResult:
    c_name = cfg.container_name(spec.source)
    if spec.protocol == "icmp":
        cmd = ["docker", "exec", c_name, "ping", "-c", "3", "-i", "0.2", "-W", "1", spec.target]
    elif spec.protocol == "dns":
        cmd = ["docker", "exec", c_name, "dig", "+time=1", "+tries=1", "+stats", spec.target, "A"]
    else:
        cmd = ["docker", "exec", c_name, "curl", "-sS", "-o", "/dev/null", "-m", "2", "-w", "%{http_code} %{time_total}", spec.target]

    observed_at = utc_now()
    loss_pct: float | None = None
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
        if spec.protocol == "icmp":
            success, rtt_ms, loss_pct, err = parse_ping_output(proc.stdout, proc.returncode)
        elif spec.protocol == "dns":
            assert spec.expected_ip is not None
            success, rtt_ms, err = parse_dig_output(proc.stdout, proc.returncode, spec.expected_ip)
        else:
            success, rtt_ms, err = parse_curl_output(proc.stdout, proc.returncode)
    except subprocess.TimeoutExpired:
        success, rtt_ms, err = False, None, "exec_timeout"
    except Exception as exc:
        success, rtt_ms, err = False, None, f"runner_error:{type(exc).__name__}"

    return ProbeResult(
        source_id=dev_map[spec.source],
        target=spec.target,
        protocol=spec.protocol,
        observed_at=observed_at,
        success=success,
        rtt_ms=rtt_ms,
        loss_pct=loss_pct,
        error_type=err,
        episode_id=episode_id,
    )


def run_probes(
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
        dev_map, _ = load_device_and_interface_maps(session)

    specs = build_probe_specs(cfg)
    stop = False

    def _sig(_signum: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    start_mono = time.monotonic()
    total = 0
    logger.info("probe_runner started (%d probes per tick, interval=%ss)", len(specs), interval_s)

    with ThreadPoolExecutor(max_workers=min(12, len(specs))) as pool:
        while not stop:
            tick_start = time.monotonic()
            ep_id = read_active_episode_id(cfg.runs_dir, episode_id_override)
            futures = [pool.submit(_execute_probe, cfg, s, dev_map, ep_id) for s in specs]
            results = [f.result() for f in futures]
            with session_factory() as session:
                session.add_all(results)
                session.commit()
            total += len(results)
            ok_count = sum(1 for r in results if r.success)
            logger.info("Tick stored %d probe results (%d ok, %d fail)",
                        len(results), ok_count, len(results) - ok_count)
            if once:
                break
            if duration_s is not None and (time.monotonic() - start_mono) >= duration_s:
                break
            elapsed = time.monotonic() - tick_start
            sleep_for = max(0.0, interval_s - elapsed)
            if sleep_for > 0:
                time.sleep(sleep_for)

    logger.info("probe_runner stopped (total=%d)", total)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run periodic ICMP/DNS/HTTP probes into NetSentinel DB")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--database-url", default=None)
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--duration-s", type=float, default=None)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--episode-id", default=None)
    args = parser.parse_args()
    return run_probes(
        config_path=args.config,
        database_url=args.database_url,
        interval_s=args.interval,
        duration_s=args.duration_s,
        once=args.once,
        episode_id_override=args.episode_id,
    )


if __name__ == "__main__":
    raise SystemExit(main())
