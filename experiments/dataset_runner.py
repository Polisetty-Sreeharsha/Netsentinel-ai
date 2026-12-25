from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import logging
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

from fault_injector.config import LabConfig, load_config
from storage.db import create_db_engine, init_db
from storage.seed import import_manifests, seed_topology


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("dataset_runner")


@dataclass(frozen=True)
class EpisodeSpec:
    scenario: str
    split_tag: str
    target: str | None = None
    loss_pct: int | None = None
    delay_ms: int | None = None
    jitter_ms: int | None = None
    dns_mode: str | None = None
    seed: int = 1


def build_preset(name: str) -> list[EpisodeSpec]:
    if name == "pilot":
        return [
            EpisodeSpec("healthy", "train", seed=101),
            EpisodeSpec("healthy", "val", seed=102),
            EpisodeSpec("link_down", "train", target="r1-r3", seed=103),
            EpisodeSpec("link_down", "val", target="r1-r4", seed=104),
            EpisodeSpec("packet_loss", "train", target="r1-r3", loss_pct=20, seed=105),
            EpisodeSpec("packet_loss", "val", target="r1-r4", loss_pct=15, seed=106),
            EpisodeSpec("high_latency", "train", target="r1-r3", delay_ms=200, jitter_ms=15, seed=107),
            EpisodeSpec("high_latency", "val", target="r1-r4", delay_ms=300, jitter_ms=25, seed=108),
            EpisodeSpec("dns_failure", "train", dns_mode="dead_resolver", seed=109),
            EpisodeSpec("dns_failure", "val", dns_mode="stop_container", seed=110),
            EpisodeSpec("router_down", "train", target="r2", seed=111),
            EpisodeSpec("router_down", "val", target="r3", seed=112),
        ]
    if name == "full":
        specs: list[EpisodeSpec] = []
        seed = 200
        for split in ("train", "train", "val"):
            specs.append(EpisodeSpec("healthy", split, seed=seed)); seed += 1
        for split, tgt in (("train", "r1-r3"), ("train", "r1-r4"), ("train", "r3-r4"), ("val", "r1-r2")):
            specs.append(EpisodeSpec("link_down", split, target=tgt, seed=seed)); seed += 1
        for split, tgt, pct in (
            ("train", "r1-r3", 10),
            ("train", "r1-r4", 20),
            ("train", "r3-r4", 30),
            ("val", "r1-r3", 25),
            ("param_holdout", "r1-r3", 35),
            ("param_holdout", "r1-r4", 40),
        ):
            specs.append(EpisodeSpec("packet_loss", split, target=tgt, loss_pct=pct, seed=seed)); seed += 1
        for split, tgt, ms in (
            ("train", "r1-r3", 100),
            ("train", "r1-r4", 200),
            ("train", "r3-r4", 350),
            ("val", "r1-r3", 250),
            ("param_holdout", "r1-r3", 500),
            ("param_holdout", "r1-r4", 600),
        ):
            specs.append(EpisodeSpec("high_latency", split, target=tgt, delay_ms=ms, jitter_ms=20, seed=seed)); seed += 1
        for split, mode in (("train", "dead_resolver"), ("train", "stop_container"), ("val", "dead_resolver")):
            specs.append(EpisodeSpec("dns_failure", split, dns_mode=mode, seed=seed)); seed += 1
        for split, rtr in (("train", "r2"), ("train", "r3"), ("val", "r4")):
            specs.append(EpisodeSpec("router_down", split, target=rtr, seed=seed)); seed += 1
        return specs
    raise ValueError(f"Unknown preset {name!r}. Valid: pilot, full")


def _check_logs_readable(cfg: LabConfig) -> None:
    unreadable = []
    for r in sorted(cfg.routers):
        p = cfg.root_dir / "lab" / "logs" / r / "frr.log"
        try:
            with p.open("r", encoding="utf-8"):
                pass
        except Exception as exc:
            unreadable.append(f"{p} ({exc})")
    if unreadable:
        raise RuntimeError(
            "FRR logs not readable. Run 'sudo chmod 0644 lab/logs/r*/frr.log' first:\n"
            + "\n".join(unreadable)
        )


def _wait_for_ospf_full(cfg: LabConfig, timeout_s: int = 75) -> None:
    deadline = time.monotonic() + timeout_s
    expected = len(cfg.routers) - 1
    while time.monotonic() < deadline:
        all_ok = True
        for r in sorted(cfg.routers):
            proc = subprocess.run(
                ["docker", "exec", cfg.container_name(r), "vtysh", "-c", "show ip ospf neighbor json"],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                all_ok = False
                break
            try:
                nbrs = json.loads(proc.stdout).get("neighbors", {})
                full_cnt = sum(
                    1
                    for entries in nbrs.values()
                    for e in entries
                    if "Full" in str(e.get("nbrState", ""))
                )
            except Exception:
                all_ok = False
                break
            if full_cnt < expected:
                all_ok = False
                break
        if all_ok:
            return
        time.sleep(3)
    raise RuntimeError(f"Timed out after {timeout_s}s waiting for {expected}/{expected} Full OSPF neighbors.")


def _episode_cmd(spec: EpisodeSpec, args: argparse.Namespace) -> list[str]:
    cmd = [
        sys.executable, "-m", "fault_injector.runner",
        "--config", args.config,
        "--scenario", spec.scenario,
        "--split-tag", spec.split_tag,
        "--seed", str(spec.seed),
        "--baseline-s", str(args.baseline_s),
        "--fault-s", str(args.fault_s),
        "--recovery-s", str(args.recovery_s),
    ]
    if spec.target:
        cmd += ["--target", spec.target]
    if spec.loss_pct is not None:
        cmd += ["--loss-pct", str(spec.loss_pct)]
    if spec.delay_ms is not None:
        cmd += ["--delay-ms", str(spec.delay_ms)]
    if spec.jitter_ms is not None:
        cmd += ["--jitter-ms", str(spec.jitter_ms)]
    if spec.dns_mode:
        cmd += ["--dns-mode", spec.dns_mode]
    return cmd


def main() -> int:
    parser = argparse.ArgumentParser(description="Run collectors alongside a preset batch of fault episodes")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--database-url", default=None)
    parser.add_argument("--preset", choices=["pilot", "full"], default="pilot")
    parser.add_argument("--baseline-s", type=int, default=20)
    parser.add_argument("--fault-s", type=int, default=30)
    parser.add_argument("--recovery-s", type=int, default=20)
    parser.add_argument("--probe-interval", type=float, default=5.0)
    args = parser.parse_args()

    cfg = load_config(args.config)
    _check_logs_readable(cfg)
    _wait_for_ospf_full(cfg, timeout_s=30)

    engine = create_db_engine(args.database_url)
    sf = init_db(engine)
    with sf() as s:
        seed_topology(s, cfg)

    specs = build_preset(args.preset)
    procs: list[subprocess.Popen[Any]] = []
    try:
        for mod, interval in (
            ("collectors.log_collector", 1.0),
            ("collectors.probe_runner", args.probe_interval),
            ("collectors.counter_poller", args.probe_interval),
        ):
            cmd = [sys.executable, "-m", mod, "--config", args.config, "--interval", str(interval)]
            if args.database_url:
                cmd += ["--database-url", args.database_url]
            procs.append(subprocess.Popen(cmd))

        logger.info("Warming up collectors for 7s...")
        time.sleep(7)

        for idx, spec in enumerate(specs, start=1):
            logger.info("=== Episode %d/%d: scenario=%s split=%s target=%s ===",
                        idx, len(specs), spec.scenario, spec.split_tag, spec.target or spec.dns_mode)
            res = subprocess.run(_episode_cmd(spec, args), check=False)
            if res.returncode != 0:
                logger.warning("Episode %d exited with rc=%d; continuing after cleanup wait", idx, res.returncode)
            with sf() as s:
                import_manifests(s, cfg.runs_dir / "manifests.jsonl")
            if spec.scenario != "healthy":
                logger.info("Waiting for OSPF Full neighbors before next episode...")
                _wait_for_ospf_full(cfg, timeout_s=75)
                time.sleep(5)
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        with sf() as s:
            imported = import_manifests(s, cfg.runs_dir / "manifests.jsonl")
        logger.info("Dataset run finished (new manifests imported=%d)", imported)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
