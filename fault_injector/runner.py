from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import random
import signal
import subprocess
import sys
import threading
import uuid
from typing import Any

from fault_injector.config import LabConfig, load_config
from fault_injector.scenarios import (
    ALL_SCENARIOS,
    CommandStep,
    FaultPlan,
    build_cleanup_all_steps,
    build_fault_plan,
    parse_mtu,
)


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("fault_injector")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _run_step(step: CommandStep, dry_run: bool = False) -> subprocess.CompletedProcess[str] | None:
    logger.info("cmd step=%r argv=%s", step.description, step.argv)
    if dry_run:
        return None
    proc = subprocess.run(step.argv, capture_output=True, text=True, check=False)
    combined = f"{proc.stdout}\n{proc.stderr}"
    if proc.returncode != 0:
        if any(tok in combined for tok in step.ignore_substrings):
            logger.info("cmd already clean (%s): %s", step.description, combined.strip())
            return proc
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}) for '{step.description}': {combined.strip()}"
        )
    return proc


def _check_iptables(cfg: LabConfig, node: str) -> None:
    c_name = cfg.container_name(node)
    proc = subprocess.run(
        ["docker", "exec", c_name, "sh", "-c", "command -v iptables"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"iptables is not installed in {c_name}. "
            "Bake iptables into a custom image before running the unseen 'http_block' fault."
        )


def _snapshot_mtu_steps(cfg: LabConfig, plan: FaultPlan) -> tuple[list[CommandStep], list[CommandStep], dict[str, int]]:
    assert plan.target_mtu_pair is not None
    apply_steps: list[CommandStep] = []
    cleanup_steps: list[CommandStep] = []
    original_mtus: dict[str, int] = {}

    for (node, ifname), target_mtu in zip(plan.requires_mtu_snapshot, plan.target_mtu_pair):
        c_name = cfg.container_name(node)
        proc = subprocess.run(
            ["docker", "exec", c_name, "ip", "-o", "link", "show", "dev", ifname],
            capture_output=True,
            text=True,
            check=True,
        )
        orig_mtu = parse_mtu(proc.stdout)
        original_mtus[f"{node}:{ifname}"] = orig_mtu
        apply_steps.append(
            CommandStep(
                argv=["docker", "exec", c_name, "ip", "link", "set", "dev", ifname, "mtu", str(target_mtu)],
                description=f"Set MTU {target_mtu} on {node}:{ifname} (was {orig_mtu})",
            )
        )
        cleanup_steps.append(
            CommandStep(
                argv=["docker", "exec", c_name, "ip", "link", "set", "dev", ifname, "mtu", str(orig_mtu)],
                description=f"Restore MTU {orig_mtu} on {node}:{ifname}",
            )
        )
    return apply_steps, cleanup_steps, original_mtus


def _save_manifest(runs_dir: Path, manifest: dict[str, Any]) -> Path:
    ep_dir = runs_dir / manifest["episode_id"]
    ep_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = ep_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    index_path = runs_dir / "manifests.jsonl"
    with index_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(manifest) + "\n")
    return manifest_path


def _jitter_duration(base_s: int, jitter_s: int, rng: random.Random) -> int:
    if jitter_s <= 0:
        return base_s
    return max(5, base_s + rng.randint(-jitter_s, jitter_s))


def run_episode(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.cleanup_only:
        logger.info("Running full cleanup sweep on lab '%s'", cfg.lab_name)
        for step in build_cleanup_all_steps(cfg):
            try:
                _run_step(step, dry_run=args.dry_run)
            except Exception as exc:
                logger.warning("Cleanup step warning (%s): %s", step.description, exc)
        logger.info("Cleanup sweep finished.")
        return 0

    seed = args.seed if args.seed is not None else random.SystemRandom().randint(1, 2_147_483_647)
    rng = random.Random(seed)
    episode_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{args.scenario}_{uuid.uuid4().hex[:6]}"

    plan = build_fault_plan(
        cfg,
        args.scenario,
        rng,
        split_tag=args.split_tag,
        target=args.target,
        loss_pct=args.loss_pct,
        burst_corr=args.burst_corr,
        delay_ms=args.delay_ms,
        jitter_ms=args.jitter_ms,
        dns_mode=args.dns_mode,
    )

    base_s = args.baseline_s if args.baseline_s is not None else cfg.baseline_seconds
    fault_s = args.fault_s if args.fault_s is not None else cfg.fault_seconds
    rec_s = args.recovery_s if args.recovery_s is not None else cfg.recovery_seconds
    d_jit = args.duration_jitter_s

    baseline_dur = _jitter_duration(base_s, d_jit, rng)
    fault_dur = _jitter_duration(fault_s, d_jit, rng)
    recovery_dur = _jitter_duration(rec_s, d_jit, rng)

    apply_steps = list(plan.apply_steps)
    cleanup_steps = list(plan.cleanup_steps)
    params = dict(plan.params)

    manifest: dict[str, Any] = {
        "episode_id": episode_id,
        "scenario": args.scenario,
        "fault_class": plan.fault_class,
        "split_tag": args.split_tag,
        "topology_version": cfg.topology_version,
        "seed": seed,
        "params": params,
        "durations_s": {
            "baseline": baseline_dur,
            "fault": fault_dur,
            "recovery": recovery_dur,
        },
        "started_at": _utc_now(),
        "fault_started_at": None,
        "fault_ended_at": None,
        "ended_at": None,
        "status": "dry_run" if args.dry_run else "running",
        "error": None,
    }

    if args.dry_run:
        if plan.requires_mtu_snapshot:
            logger.info("dry-run: will snapshot current MTU on %s and restore after test", plan.requires_mtu_snapshot)
        if plan.requires_iptables_node:
            logger.info("dry-run: requires iptables in container %s", cfg.container_name(plan.requires_iptables_node))
        for step in apply_steps:
            _run_step(step, dry_run=True)
        for step in cleanup_steps:
            _run_step(step, dry_run=True)
        print(json.dumps(manifest, indent=2))
        return 0

    if plan.requires_iptables_node:
        _check_iptables(cfg, plan.requires_iptables_node)
    if plan.requires_mtu_snapshot:
        mtu_apply, mtu_cleanup, orig_mtus = _snapshot_mtu_steps(cfg, plan)
        apply_steps.extend(mtu_apply)
        cleanup_steps.extend(mtu_cleanup)
        params["original_mtus"] = orig_mtus

    stop_event = threading.Event()

    def _handle_signal(signum: int, _frame: Any) -> None:
        logger.warning("Received signal %s; aborting episode and running cleanup.", signum)
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    fault_applied = False
    try:
        logger.info("Episode %s started: scenario=%s baseline=%ss fault=%ss recovery=%ss",
                    episode_id, args.scenario, baseline_dur, fault_dur, recovery_dur)
        if stop_event.wait(baseline_dur):
            manifest["status"] = "aborted"
            return 130

        manifest["fault_started_at"] = _utc_now()
        fault_applied = bool(apply_steps)
        for step in apply_steps:
            _run_step(step)

        if stop_event.wait(fault_dur):
            manifest["status"] = "aborted"
            return 130

        manifest["fault_ended_at"] = _utc_now()
        for step in cleanup_steps:
            _run_step(step)
        fault_applied = False

        if stop_event.wait(recovery_dur):
            manifest["status"] = "aborted"
            return 130

        manifest["status"] = "completed"
        return 0

    except Exception as exc:
        logger.exception("Episode %s failed", episode_id)
        manifest["status"] = "failed"
        manifest["error"] = str(exc)
        return 1

    finally:
        if fault_applied:
            logger.info("Executing guaranteed cleanup for episode %s...", episode_id)
            manifest["fault_ended_at"] = manifest["fault_ended_at"] or _utc_now()
            for step in cleanup_steps:
                try:
                    _run_step(step)
                except Exception as cleanup_exc:
                    logger.error("Cleanup error (%s): %s", step.description, cleanup_exc)
                    manifest["status"] = "cleanup_failed"
                    manifest["error"] = f"{manifest['error'] or ''} | cleanup: {cleanup_exc}".strip(" |")
        manifest["ended_at"] = _utc_now()
        out_path = _save_manifest(cfg.runs_dir, manifest)
        logger.info("Episode %s finished status=%s manifest=%s", episode_id, manifest["status"], out_path)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="NetSentinel AI fault injector & episode runner")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument("--scenario", choices=ALL_SCENARIOS, default="healthy")
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--target", default=None, help="Link name (e.g. r1-r3), router (r2), or dns mode")
    parser.add_argument("--loss-pct", type=int, default=None)
    parser.add_argument("--burst-corr", type=int, default=None)
    parser.add_argument("--delay-ms", type=int, default=None)
    parser.add_argument("--jitter-ms", type=int, default=None)
    parser.add_argument("--dns-mode", default=None, choices=["stop_container", "dead_resolver", "block_udp53"])
    parser.add_argument("--baseline-s", type=int, default=None)
    parser.add_argument("--fault-s", type=int, default=None)
    parser.add_argument("--recovery-s", type=int, default=None)
    parser.add_argument("--duration-jitter-s", type=int, default=0)
    parser.add_argument(
        "--split-tag",
        default="manual",
        choices=["manual", "train", "val", "time_holdout", "param_holdout", "unseen_unknown", "topo_v2"],
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--cleanup-only", action="store_true")
    return parser


if __name__ == "__main__":
    sys.exit(run_episode(build_parser().parse_args()))
