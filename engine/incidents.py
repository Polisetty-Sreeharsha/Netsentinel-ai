from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from storage.models import (
    Event,
    Incident,
    IncidentCandidate,
    IncidentEvidence,
    IncidentTransition,
    ProbeResult,
    utc_now,
)


ACTIVE_STATUSES = ("open", "acknowledged", "mitigating")
ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "open": {"acknowledged", "mitigating", "resolved", "closed"},
    "acknowledged": {"mitigating", "resolved", "closed"},
    "mitigating": {"resolved", "open", "closed"},
    "resolved": {"closed", "open"},
    "closed": set(),
}
_SEV_BY_CLASS = {
    "router_down": "critical",
    "link_down": "critical",
    "dns_failure": "major",
    "packet_loss": "warning",
    "high_latency": "warning",
}
_SEV_ORDER = {"info": 0, "warning": 1, "major": 2, "critical": 3}


def severity_for_class(fault_class: str) -> str:
    return _SEV_BY_CLASS.get(fault_class, "warning")


def is_probe_verified_healthy(
    features: dict[str, float],
    *,
    expected_routers: int,
) -> bool:
    if float(features.get("reporting_router_count", 0.0)) < float(expected_routers):
        return False
    if float(features.get("if_down_count", 0.0)) > 0.0:
        return False
    if float(features.get("ospf_non_full_count", 0.0)) > 0.0:
        return False
    if float(features.get("icmp_loss_max", 0.0)) > 0.0:
        return False
    for key in (
        "icmp_success_rate",
        "dns_success_rate",
        "http_ip_success_rate",
        "http_dns_success_rate",
    ):
        if float(features.get(key, 0.0)) < 1.0:
            return False
    return True


def get_active_incident(session: Session) -> Incident | None:
    return session.scalar(
        select(Incident)
        .where(Incident.status.in_(ACTIVE_STATUSES))
        .order_by(Incident.opened_at.desc())
        .limit(1)
    )


def transition_incident(
    session: Session,
    *,
    incident_id: int,
    to_status: str,
    actor: str = "system",
    note: str | None = None,
    at: datetime | None = None,
) -> Incident:
    inc = session.get(Incident, incident_id)
    if inc is None:
        raise ValueError(f"Incident {incident_id} not found")
    allowed = ALLOWED_TRANSITIONS.get(inc.status, set())
    if to_status not in allowed:
        raise ValueError(f"Invalid transition {inc.status!r} -> {to_status!r} (allowed: {sorted(allowed)})")
    ts = at or utc_now()
    prev = inc.status
    inc.status = to_status
    if to_status in {"resolved", "closed"} and inc.closed_at is None:
        inc.closed_at = ts
    elif to_status == "open":
        inc.closed_at = None
    session.add(
        IncidentTransition(
            incident_id=inc.id,
            from_status=prev,
            to_status=to_status,
            actor=actor,
            note=note,
            transitioned_at=ts,
        )
    )
    session.commit()
    return inc


def _attach_evidence(
    session: Session,
    incident_id: int,
    events: list[Event],
    probes: list[ProbeResult],
) -> int:
    existing_ev = {
        eid
        for eid in session.scalars(
            select(IncidentEvidence.event_id).where(
                IncidentEvidence.incident_id == incident_id,
                IncidentEvidence.event_id.is_not(None),
            )
        ).all()
    }
    existing_pr = {
        pid
        for pid in session.scalars(
            select(IncidentEvidence.probe_id).where(
                IncidentEvidence.incident_id == incident_id,
                IncidentEvidence.probe_id.is_not(None),
            )
        ).all()
    }
    added = 0
    for ev in events:
        if ev.id is None or ev.id in existing_ev:
            continue
        if ev.severity in {"emergency", "alert", "critical", "error", "warning", "notice"} or "AdjChg" in ev.message:
            session.add(
                IncidentEvidence(
                    incident_id=incident_id,
                    event_id=ev.id,
                    relation="control_plane_event",
                    weight=1.0 if ev.severity != "notice" else 0.5,
                )
            )
            existing_ev.add(ev.id)
            added += 1
    for p in probes:
        if p.id is None or p.id in existing_pr:
            continue
        is_slow = p.protocol == "icmp" and p.rtt_ms is not None and p.rtt_ms >= 50.0
        if (not p.success) or (p.loss_pct or 0.0) > 0.0 or is_slow:
            session.add(
                IncidentEvidence(
                    incident_id=incident_id,
                    probe_id=p.id,
                    relation="failing_probe" if not p.success else "degraded_probe",
                    weight=1.5 if not p.success else 1.0,
                )
            )
            existing_pr.add(p.id)
            added += 1
    return added


def process_prediction(
    session: Session,
    *,
    observed_at: datetime,
    predicted_class: str,
    confidence: float,
    features: dict[str, float],
    events: list[Event],
    probes: list[ProbeResult],
    candidates: list[dict[str, Any]],
    healthy_streak: int,
    expected_routers: int,
    topology_version: int = 1,
    episode_id: str | None = None,
    resolve_healthy_streak: int = 2,
) -> tuple[Incident | None, str, int]:
    active = get_active_incident(session)

    if predicted_class == "healthy":
        if active is None:
            return None, "none", 0
        if is_probe_verified_healthy(features, expected_routers=expected_routers):
            new_streak = healthy_streak + 1
            if new_streak >= resolve_healthy_streak:
                transition_incident(
                    session,
                    incident_id=active.id,
                    to_status="resolved",
                    actor="system",
                    note=f"probe_verified_recovery (streak={new_streak})",
                    at=observed_at,
                )
                return active, "resolved", 0
            return active, "verifying_recovery", new_streak
        return active, "recovery_blocked_by_probes", 0

    sev = severity_for_class(predicted_class)
    if active is None:
        inc = Incident(
            status="open",
            severity=sev,
            opened_at=observed_at,
            topology_version=topology_version,
            episode_id=episode_id,
            predicted_class=predicted_class,
            confidence=round(confidence, 4),
        )
        session.add(inc)
        session.flush()
        session.add(
            IncidentTransition(
                incident_id=inc.id,
                from_status=None,
                to_status="open",
                actor="system",
                note=f"detected {predicted_class} (conf={confidence:.2f})",
                transitioned_at=observed_at,
            )
        )
        action = "opened"
    else:
        inc = active
        if _SEV_ORDER.get(sev, 1) > _SEV_ORDER.get(inc.severity, 1):
            inc.severity = sev
        inc.predicted_class = predicted_class
        inc.confidence = round(confidence, 4)
        action = "updated"

    session.execute(delete(IncidentCandidate).where(IncidentCandidate.incident_id == inc.id))
    for cand in candidates[:8]:
        session.add(
            IncidentCandidate(
                incident_id=inc.id,
                node_id=cand["node_id"],
                score=cand["score"],
                term_breakdown_json=cand["term_breakdown"],
                rank=cand["rank"],
            )
        )
    _attach_evidence(session, inc.id, events, probes)
    session.commit()
    return inc, action, 0
