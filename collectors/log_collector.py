from __future__ import annotations

import argparse
import logging
from pathlib import Path
import signal
import time

from collectors.common import load_device_and_interface_maps, read_active_episode_id
from fault_injector.config import load_config
from normalizer.frr_parser import parse_frr_line
from storage.db import create_db_engine, init_db
from storage.models import Event
from storage.seed import seed_topology


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("log_collector")


def _tail_once(
    router_logs: dict[str, Path],
    offsets: dict[str, tuple[int, int]],
    dev_map: dict[str, int],
    iface_map: dict[tuple[str, str], int],
    episode_id: str | None,
) -> list[Event]:
    batch: list[Event] = []
    for router, log_path in router_logs.items():
        if not log_path.exists():
            continue
        try:
            stat = log_path.stat()
            prev_inode, prev_pos = offsets.get(router, (stat.st_ino, 0))
            if stat.st_ino != prev_inode or stat.st_size < prev_pos:
                prev_pos = 0
            if stat.st_size == prev_pos:
                offsets[router] = (stat.st_ino, prev_pos)
                continue
            with log_path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(prev_pos)
                lines = fh.readlines()
                new_pos = fh.tell()
            offsets[router] = (stat.st_ino, new_pos)
        except PermissionError:
            logger.warning(
                "Permission denied reading %s. Run: sudo chmod 0644 %s",
                log_path,
                log_path,
            )
            continue

        device_id = dev_map.get(router)
        if device_id is None:
            continue
        for line in lines:
            parsed = parse_frr_line(line)
            if parsed is None:
                continue
            iface_id = (
                iface_map.get((router, parsed.interface_name))
                if parsed.interface_name
                else None
            )
            batch.append(
                Event(
                    device_id=device_id,
                    interface_id=iface_id,
                    observed_at=parsed.observed_at,
                    severity=parsed.severity,
                    facility=parsed.facility,
                    template_id=parsed.template_id,
                    message=parsed.message,
                    episode_id=episode_id,
                )
            )
    return batch


def run_collector(
    *,
    config_path: str,
    database_url: str | None,
    poll_interval: float,
    duration_s: float | None,
    from_start: bool,
    once: bool,
    episode_id_override: str | None,
) -> int:
    cfg = load_config(config_path)
    engine = create_db_engine(database_url)
    session_factory = init_db(engine)
    with session_factory() as session:
        seed_topology(session, cfg)
        dev_map, iface_map = load_device_and_interface_maps(session)

    router_logs = {
        r: cfg.root_dir / "lab" / "logs" / r / "frr.log"
        for r in sorted(cfg.routers.keys())
    }
    offsets: dict[str, tuple[int, int]] = {}
    if not from_start:
        for r, p in router_logs.items():
            if p.exists():
                st = p.stat()
                offsets[r] = (st.st_ino, st.st_size)

    stop = False

    def _sig(_signum: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    start_mono = time.monotonic()
    total_inserted = 0
    logger.info("log_collector started (from_start=%s, interval=%ss, routers=%s)",
                from_start, poll_interval, list(router_logs.keys()))

    while not stop:
        ep_id = read_active_episode_id(cfg.runs_dir, episode_id_override)
        events = _tail_once(router_logs, offsets, dev_map, iface_map, ep_id)
        if events:
            with session_factory() as session:
                session.add_all(events)
                session.commit()
            total_inserted += len(events)
            logger.info("Inserted %d FRR events (total=%d)", len(events), total_inserted)
        if once:
            break
        if duration_s is not None and (time.monotonic() - start_mono) >= duration_s:
            break
        time.sleep(poll_interval)

    logger.info("log_collector stopped (total_inserted=%d)", total_inserted)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Tail FRR log files into the NetSentinel DB")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--database-url", default=None)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--duration-s", type=float, default=None)
    parser.add_argument("--from-start", action="store_true")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--episode-id", default=None)
    args = parser.parse_args()
    return run_collector(
        config_path=args.config,
        database_url=args.database_url,
        poll_interval=args.interval,
        duration_s=args.duration_s,
        from_start=args.from_start,
        once=args.once,
        episode_id_override=args.episode_id,
    )


if __name__ == "__main__":
    raise SystemExit(main())
