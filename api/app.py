from __future__ import annotations

from collections import defaultdict
import ipaddress
import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from engine.incidents import ACTIVE_STATUSES, ALLOWED_TRANSITIONS, get_active_incident, transition_incident
from features.extractor import as_utc
from storage.db import create_db_engine, init_db
from storage.models import (
    Device,
    Episode,
    Event,
    FeatureWindow,
    Incident,
    IncidentCandidate,
    IncidentEvidence,
    IncidentTransition,
    Interface,
    InterfaceMetric,
    Link,
    ModelRecord,
    OspfNeighbor,
    Prediction,
    ProbeResult,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"


class TransitionRequest(BaseModel):
    to_status: str = Field(..., min_length=1)
    actor: str = Field(default="operator", min_length=1, max_length=64)
    note: str | None = Field(default=None, max_length=500)


def _iso(dt: Any) -> str | None:
    return as_utc(dt).isoformat() if dt is not None else None


def _load_latest_metrics(s: Session) -> tuple[dict[int, list[InterfaceMetric]], set[int]]:
    rows = s.scalars(select(InterfaceMetric).order_by(InterfaceMetric.observed_at.desc()).limit(256)).all()
    latest: dict[tuple[int, int], InterfaceMetric] = {}
    for m in rows:
        key = (m.device_id, m.interface_id)
        if key not in latest:
            latest[key] = m
    by_dev: dict[int, list[InterfaceMetric]] = defaultdict(list)
    for m in latest.values():
        by_dev[m.device_id].append(m)
    return by_dev, {m.device_id for m in latest.values()}


def _load_latest_ospf(s: Session) -> dict[int, list[OspfNeighbor]]:
    rows = s.scalars(select(OspfNeighbor).order_by(OspfNeighbor.observed_at.desc()).limit(256)).all()
    latest_ts: dict[int, Any] = {}
    for o in rows:
        ts = as_utc(o.observed_at)
        if o.device_id not in latest_ts or ts > latest_ts[o.device_id]:
            latest_ts[o.device_id] = ts
    out: dict[int, list[OspfNeighbor]] = defaultdict(list)
    for o in rows:
        if as_utc(o.observed_at) == latest_ts.get(o.device_id):
            out[o.device_id].append(o)
    return out


def _read_model_metrics(rec: ModelRecord) -> dict[str, Any]:
    data: dict[str, Any] = {}
    raw = Path(rec.artifact_path)
    for companion in (raw.with_suffix(".metrics.json"), (REPO_ROOT / raw).with_suffix(".metrics.json")):
        if companion.exists():
            try:
                loaded = json.loads(companion.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
                    break
            except (OSError, json.JSONDecodeError):
                continue
    if not data and isinstance(rec.metrics_json, dict):
        data = dict(rec.metrics_json)
    if data:
        data = dict(data)
        cands = data.get("candidates") or {}
        best_name = data.get("best_model") or data.get("algorithm") or getattr(rec, "algorithm", None)
        if (not best_name or best_name not in cands) and cands:
            best_name = max(cands, key=lambda k: float((cands[k] or {}).get("macro_f1", -1.0)))
        if best_name:
            data["best_model"] = best_name
        if data.get("val_macro_f1") is None and best_name in cands:
            data["val_macro_f1"] = (cands[best_name] or {}).get("macro_f1")
    return data


def _serialize_incident_summary(s: Session, inc: Incident, dev_map: dict[int, Device]) -> dict[str, Any]:
    top_cand = s.scalar(
        select(IncidentCandidate)
        .where(IncidentCandidate.incident_id == inc.id)
        .order_by(IncidentCandidate.rank.asc())
        .limit(1)
    )
    ev_count = s.scalar(
        select(func.count()).select_from(IncidentEvidence).where(IncidentEvidence.incident_id == inc.id)
    ) or 0
    tr_count = s.scalar(
        select(func.count()).select_from(IncidentTransition).where(IncidentTransition.incident_id == inc.id)
    ) or 0
    top_name = dev_map[top_cand.node_id].name if top_cand and top_cand.node_id in dev_map else None
    return {
        "id": inc.id,
        "status": inc.status,
        "severity": inc.severity,
        "predicted_class": inc.predicted_class,
        "confidence": inc.confidence,
        "episode_id": inc.episode_id,
        "topology_version": inc.topology_version,
        "opened_at": _iso(inc.opened_at),
        "closed_at": _iso(inc.closed_at),
        "top_candidate": top_name,
        "top_score": top_cand.score if top_cand else None,
        "evidence_count": int(ev_count),
        "transition_count": int(tr_count),
        "allowed_transitions": sorted(ALLOWED_TRANSITIONS.get(inc.status, set())),
    }


def create_app(database_url: str | None = None) -> FastAPI:
    engine = create_db_engine(database_url)
    session_factory = init_db(engine)

    app = FastAPI(title="NetSentinel AI", version="0.6.0")
    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/health")
    async def api_health() -> dict[str, Any]:
        with session_factory() as s:
            devices = s.scalars(select(Device)).all()
            router_ids = {d.id for d in devices if d.role == "router"}
            by_dev, reporting_ids = _load_latest_metrics(s)
            ospf_map = _load_latest_ospf(s)
            ospf_full = sum(1 for rows in ospf_map.values() for o in rows if o.state == "Full")
            inc_total = s.scalar(select(func.count()).select_from(Incident)) or 0
            inc_active = s.scalar(
                select(func.count()).select_from(Incident).where(Incident.status.in_(ACTIVE_STATUSES))
            ) or 0
            active = get_active_incident(s)
            latest_pred_row = s.execute(
                select(Prediction, FeatureWindow.window_start)
                .join(FeatureWindow, Prediction.window_id == FeatureWindow.id)
                .order_by(FeatureWindow.window_start.desc())
                .limit(1)
            ).first()
            rec = s.scalar(select(ModelRecord).order_by(ModelRecord.trained_at.desc()).limit(1))
            metrics = _read_model_metrics(rec) if rec else {}
            best_name = metrics.get("best_model") or metrics.get("algorithm")
            best_f1 = metrics.get("val_macro_f1")
            if best_f1 is None and best_name:
                best_f1 = (metrics.get("candidates", {}).get(best_name, {}) or {}).get("macro_f1")
            return {
                "ok": True,
                "device_count": len(devices),
                "router_count": len(router_ids),
                "reporting_routers": len(router_ids & reporting_ids),
                "interfaces_down": sum(
                    1 for rows in by_dev.values() for m in rows if (m.oper_state or "").upper() in {"DOWN", "LOWERLAYERDOWN"}
                ),
                "ospf_full_total": ospf_full,
                "incidents_total": int(inc_total),
                "incidents_active": int(inc_active),
                "active_incident_id": active.id if active else None,
                "active_incident_status": active.status if active else None,
                "latest_prediction": {
                    "predicted_class": latest_pred_row[0].predicted_class,
                    "probabilities": latest_pred_row[0].probabilities_json,
                    "model_version": latest_pred_row[0].model_version,
                    "window_start": _iso(latest_pred_row[1]),
                } if latest_pred_row else None,
                "model": {
                    "version": rec.version,
                    "macro_f1": best_f1,
                    "trained_at": _iso(rec.trained_at),
                } if rec else None,
            }

    @app.get("/api/topology")
    async def api_topology(topology_version: int = Query(default=1)) -> dict[str, Any]:
        with session_factory() as s:
            devices = s.scalars(select(Device).where(Device.topology_version == topology_version)).all()
            if not devices:
                devices = s.scalars(select(Device)).all()
            dev_map = {d.id: d for d in devices}
            interfaces = s.scalars(select(Interface)).all()
            if_map = {i.id: i for i in interfaces}
            by_dev, reporting_ids = _load_latest_metrics(s)
            ospf_map = _load_latest_ospf(s)

            active = get_active_incident(s)
            cand_map: dict[int, IncidentCandidate] = {}
            if active is not None:
                for c in s.scalars(select(IncidentCandidate).where(IncidentCandidate.incident_id == active.id)).all():
                    cand_map[c.node_id] = c

            recent_probes = s.scalars(select(ProbeResult).order_by(ProbeResult.observed_at.desc()).limit(24)).all()
            dns_fail = any(p.protocol == "dns" and not p.success for p in recent_probes[:12])
            http_fail = any(p.protocol == "http" and not p.success for p in recent_probes[:12])

            nodes: list[dict[str, Any]] = []
            for d in sorted(devices, key=lambda x: x.name):
                if_rows = by_dev.get(d.id, [])
                down_ifs = [
                    if_map[m.interface_id].name
                    for m in if_rows
                    if m.interface_id in if_map and (m.oper_state or "").upper() in {"DOWN", "LOWERLAYERDOWN"}
                ]
                o_rows = ospf_map.get(d.id, [])
                full_cnt = sum(1 for o in o_rows if o.state == "Full")
                cand = cand_map.get(d.id)
                if d.role == "router":
                    if reporting_ids and d.id not in reporting_ids:
                        status = "down"
                    elif down_ifs or any(o.state != "Full" for o in o_rows):
                        status = "degraded"
                    else:
                        status = "up"
                elif d.role == "dns":
                    status = "down" if dns_fail else "up"
                elif d.role == "http":
                    status = "down" if http_fail else "up"
                else:
                    status = "up"
                nodes.append({
                    "id": d.id,
                    "name": d.name,
                    "role": d.role,
                    "router_id": d.router_id,
                    "status": status,
                    "ospf_full": full_cnt,
                    "interfaces_down": down_ifs,
                    "rca_rank": cand.rank if cand else None,
                    "rca_score": cand.score if cand else None,
                    "rca_terms": cand.term_breakdown_json if cand else {},
                })

            links: list[dict[str, Any]] = []
            seen_pairs: set[tuple[str, str]] = set()
            if_state = {
                m.interface_id: (m.oper_state or "").upper()
                for rows in by_dev.values()
                for m in rows
            }
            for lnk in s.scalars(select(Link).where(Link.topology_version == topology_version)).all():
                ia, ib = if_map.get(lnk.endpoint_a_if), if_map.get(lnk.endpoint_b_if)
                if not ia or not ib or ia.device_id not in dev_map or ib.device_id not in dev_map:
                    continue
                da, db = dev_map[ia.device_id], dev_map[ib.device_id]
                sa, sb = if_state.get(ia.id, ""), if_state.get(ib.id, "")
                l_status = "down" if ("DOWN" in sa or "DOWN" in sb or "LOWERLAYERDOWN" in sa or "LOWERLAYERDOWN" in sb) else "up"
                kind = "mesh" if da.role == "router" and db.role == "router" else "edge"
                links.append({"id": lnk.id, "name": lnk.name, "source": da.name, "target": db.name, "kind": kind, "status": l_status})
                seen_pairs.add(tuple(sorted((da.name, db.name))))

            subnet_members: dict[ipaddress.IPv4Network, list[Device]] = defaultdict(list)
            for iface in interfaces:
                if iface.device_id not in dev_map or not iface.ip:
                    continue
                try:
                    net = ipaddress.ip_interface(iface.ip).network
                    if net.prefixlen < 30:
                        subnet_members[net].append(dev_map[iface.device_id])
                except ValueError:
                    continue
            for members in subnet_members.values():
                routers = [d for d in members if d.role == "router"]
                hosts = [d for d in members if d.role in {"dns", "http"}]
                for h in hosts:
                    for r in routers:
                        pair = tuple(sorted((h.name, r.name)))
                        if pair in seen_pairs:
                            continue
                        seen_pairs.add(pair)
                        links.append({
                            "id": f"svc-{h.name}-{r.name}",
                            "name": f"{r.name}-{h.name}",
                            "source": r.name,
                            "target": h.name,
                            "kind": "service",
                            "status": "down" if (h.role == "dns" and dns_fail) or (h.role == "http" and http_fail) else "up",
                        })

            return {
                "active_incident_id": active.id if active else None,
                "active_incident_class": active.predicted_class if active else None,
                "nodes": nodes,
                "links": links,
            }

    @app.get("/api/incidents")
    async def api_incidents(status: str | None = None, limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        with session_factory() as s:
            dev_map = {d.id: d for d in s.scalars(select(Device)).all()}
            stmt = select(Incident).order_by(Incident.opened_at.desc()).limit(limit)
            if status == "active":
                stmt = select(Incident).where(Incident.status.in_(ACTIVE_STATUSES)).order_by(Incident.opened_at.desc()).limit(limit)
            elif status and status != "all":
                stmt = select(Incident).where(Incident.status == status).order_by(Incident.opened_at.desc()).limit(limit)
            rows = s.scalars(stmt).all()
            return {"incidents": [_serialize_incident_summary(s, inc, dev_map) for inc in rows]}

    @app.get("/api/incidents/{incident_id}")
    async def api_incident_detail(incident_id: int) -> dict[str, Any]:
        with session_factory() as s:
            inc = s.get(Incident, incident_id)
            if inc is None:
                raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
            dev_map = {d.id: d for d in s.scalars(select(Device)).all()}
            summary = _serialize_incident_summary(s, inc, dev_map)

            cands = s.scalars(
                select(IncidentCandidate)
                .where(IncidentCandidate.incident_id == incident_id)
                .order_by(IncidentCandidate.rank.asc())
            ).all()
            ev_rows = s.scalars(
                select(IncidentEvidence).where(IncidentEvidence.incident_id == incident_id)
            ).all()
            ev_ids = [r.event_id for r in ev_rows if r.event_id is not None]
            pr_ids = [r.probe_id for r in ev_rows if r.probe_id is not None]
            events = s.scalars(
                select(Event).where(Event.id.in_(ev_ids)).order_by(Event.observed_at.desc()).limit(40)
            ).all() if ev_ids else []
            probes = s.scalars(
                select(ProbeResult).where(ProbeResult.id.in_(pr_ids)).order_by(ProbeResult.observed_at.desc()).limit(40)
            ).all() if pr_ids else []
            transitions = s.scalars(
                select(IncidentTransition)
                .where(IncidentTransition.incident_id == incident_id)
                .order_by(IncidentTransition.transitioned_at.asc())
            ).all()
            return {
                **summary,
                "candidates": [
                    {
                        "rank": c.rank,
                        "node_id": c.node_id,
                        "device_name": dev_map[c.node_id].name if c.node_id in dev_map else str(c.node_id),
                        "role": dev_map[c.node_id].role if c.node_id in dev_map else "unknown",
                        "score": c.score,
                        "term_breakdown": c.term_breakdown_json or {},
                    }
                    for c in cands
                ],
                "events": [
                    {
                        "id": e.id,
                        "device": dev_map[e.device_id].name if e.device_id in dev_map else str(e.device_id),
                        "observed_at": _iso(e.observed_at),
                        "severity": e.severity,
                        "facility": e.facility,
                        "template_id": e.template_id,
                        "message": e.message,
                    }
                    for e in events
                ],
                "probes": [
                    {
                        "id": p.id,
                        "source": dev_map[p.source_id].name if p.source_id in dev_map else str(p.source_id),
                        "target": p.target,
                        "protocol": p.protocol,
                        "observed_at": _iso(p.observed_at),
                        "success": p.success,
                        "rtt_ms": p.rtt_ms,
                        "loss_pct": p.loss_pct,
                        "error_type": p.error_type,
                    }
                    for p in probes
                ],
                "transitions": [
                    {
                        "from_status": t.from_status,
                        "to_status": t.to_status,
                        "actor": t.actor,
                        "note": t.note,
                        "transitioned_at": _iso(t.transitioned_at),
                    }
                    for t in transitions
                ],
            }

    @app.post("/api/incidents/{incident_id}/transition")
    async def api_transition_incident(incident_id: int, req: TransitionRequest) -> dict[str, Any]:
        with session_factory() as s:
            if s.get(Incident, incident_id) is None:
                raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
            try:
                inc = transition_incident(
                    s,
                    incident_id=incident_id,
                    to_status=req.to_status.strip().lower(),
                    actor=req.actor.strip(),
                    note=req.note.strip() if req.note else None,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            dev_map = {d.id: d for d in s.scalars(select(Device)).all()}
            return _serialize_incident_summary(s, inc, dev_map)

    @app.get("/api/models")
    async def api_models() -> dict[str, Any]:
        with session_factory() as s:
            recs = s.scalars(select(ModelRecord).order_by(ModelRecord.trained_at.desc()).limit(10)).all()
            models_out = [
                {
                    "version": r.version,
                    "artifact_path": r.artifact_path,
                    "trained_at": _iso(r.trained_at),
                    "metrics": _read_model_metrics(r),
                }
                for r in recs
            ]
            preds = s.execute(
                select(Prediction, FeatureWindow.window_start, FeatureWindow.episode_id)
                .join(FeatureWindow, Prediction.window_id == FeatureWindow.id)
                .order_by(FeatureWindow.window_start.desc())
                .limit(20)
            ).all()
            return {
                "models": models_out,
                "recent_predictions": [
                    {
                        "window_start": _iso(ws),
                        "episode_id": ep_id,
                        "model_version": p.model_version,
                        "predicted_class": p.predicted_class,
                        "probabilities": p.probabilities_json,
                    }
                    for p, ws, ep_id in preds
                ],
            }

    @app.get("/api/telemetry/recent")
    async def api_telemetry_recent(limit: int = Query(default=25, ge=5, le=100)) -> dict[str, Any]:
        with session_factory() as s:
            dev_map = {d.id: d for d in s.scalars(select(Device)).all()}
            probes = s.scalars(select(ProbeResult).order_by(ProbeResult.observed_at.desc()).limit(limit)).all()
            events = s.scalars(select(Event).order_by(Event.observed_at.desc()).limit(limit)).all()
            episodes = s.scalars(select(Episode).order_by(Episode.started_at.desc()).limit(10)).all()
            return {
                "probes": [
                    {
                        "source": dev_map[p.source_id].name if p.source_id in dev_map else str(p.source_id),
                        "target": p.target,
                        "protocol": p.protocol,
                        "observed_at": _iso(p.observed_at),
                        "success": p.success,
                        "rtt_ms": p.rtt_ms,
                        "loss_pct": p.loss_pct,
                        "error_type": p.error_type,
                    }
                    for p in probes
                ],
                "events": [
                    {
                        "device": dev_map[e.device_id].name if e.device_id in dev_map else str(e.device_id),
                        "observed_at": _iso(e.observed_at),
                        "severity": e.severity,
                        "facility": e.facility,
                        "template_id": e.template_id,
                        "message": e.message,
                    }
                    for e in events
                ],
                "episodes": [
                    {
                        "id": ep.id,
                        "started_at": _iso(ep.started_at),
                        "ended_at": _iso(ep.ended_at),
                    }
                    for ep in episodes
                ],
            }

    return app


app = create_app()
