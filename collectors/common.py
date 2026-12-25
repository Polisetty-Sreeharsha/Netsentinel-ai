from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from storage.models import Device, Interface


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def read_active_episode_id(runs_dir: Path, override: str | None = None) -> str | None:
    if override:
        return override
    marker = runs_dir / ".active_episode"
    if not marker.exists():
        return None
    value = marker.read_text(encoding="utf-8").strip()
    return value or None


def load_device_and_interface_maps(
    session: Session,
) -> tuple[dict[str, int], dict[tuple[str, str], int]]:
    devices = session.scalars(select(Device)).all()
    dev_by_name = {d.name: d.id for d in devices}
    name_by_id = {d.id: d.name for d in devices}
    ifaces = session.scalars(select(Interface)).all()
    iface_map = {(name_by_id[i.device_id], i.name): i.id for i in ifaces}
    return dev_by_name, iface_map
