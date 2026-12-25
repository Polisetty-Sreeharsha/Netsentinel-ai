from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


# SQLite only auto-increments INTEGER PRIMARY KEY, not BIGINT PRIMARY KEY.
PK_INT = BigInteger().with_variant(Integer, "sqlite")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    router_id: Mapped[str | None] = mapped_column(String(45), nullable=True)
    mgmt_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    topology_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class Interface(Base):
    __tablename__ = "interfaces"
    __table_args__ = (UniqueConstraint("device_id", "name", name="uq_device_interface"),)

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id"), nullable=False)
    name: Mapped[str] = mapped_column(String(32), nullable=False)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mtu: Mapped[int | None] = mapped_column(Integer, nullable=True)
    admin_state: Mapped[str | None] = mapped_column(String(16), nullable=True)
    oper_state: Mapped[str | None] = mapped_column(String(16), nullable=True)


class Link(Base):
    __tablename__ = "links"
    __table_args__ = (UniqueConstraint("name", "topology_version", name="uq_link_version"),)

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    endpoint_a_if: Mapped[int] = mapped_column(ForeignKey("interfaces.id"), nullable=False)
    endpoint_b_if: Mapped[int] = mapped_column(ForeignKey("interfaces.id"), nullable=False)
    cost: Mapped[int | None] = mapped_column(Integer, nullable=True, default=10)
    topology_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class Episode(Base):
    __tablename__ = "episodes"

    id: Mapped[str] = mapped_column(String(96), primary_key=True)
    scenario: Mapped[str] = mapped_column(String(64), nullable=False)
    fault_class: Mapped[str] = mapped_column(String(64), nullable=False)
    split_tag: Mapped[str] = mapped_column(String(32), nullable=False, default="manual")
    params_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    fault_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    fault_ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    seed: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    topology_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="running")


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (
        Index("ix_events_observed_at", "observed_at"),
        Index("ix_events_episode_id", "episode_id"),
    )

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id"), nullable=False)
    interface_id: Mapped[int | None] = mapped_column(ForeignKey("interfaces.id"), nullable=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    facility: Mapped[str] = mapped_column(String(32), nullable=False)
    template_id: Mapped[str] = mapped_column(String(64), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    episode_id: Mapped[str | None] = mapped_column(String(96), ForeignKey("episodes.id"), nullable=True)


class ProbeResult(Base):
    __tablename__ = "probe_results"
    __table_args__ = (
        Index("ix_probe_results_observed_at", "observed_at"),
        Index("ix_probe_results_episode_id", "episode_id"),
    )

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("devices.id"), nullable=False)
    target: Mapped[str] = mapped_column(String(128), nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False)
    rtt_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    loss_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    error_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    episode_id: Mapped[str | None] = mapped_column(String(96), ForeignKey("episodes.id"), nullable=True)


class InterfaceMetric(Base):
    __tablename__ = "interface_metrics"
    __table_args__ = (
        Index("ix_interface_metrics_observed_at", "observed_at"),
        Index("ix_interface_metrics_episode_id", "episode_id"),
    )

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id"), nullable=False)
    interface_id: Mapped[int] = mapped_column(ForeignKey("interfaces.id"), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    in_octets: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    out_octets: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    in_errors: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    out_drops: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    oper_state: Mapped[str | None] = mapped_column(String(16), nullable=True)
    episode_id: Mapped[str | None] = mapped_column(String(96), ForeignKey("episodes.id"), nullable=True)


class OspfNeighbor(Base):
    __tablename__ = "ospf_neighbors"
    __table_args__ = (
        Index("ix_ospf_neighbors_observed_at", "observed_at"),
        Index("ix_ospf_neighbors_episode_id", "episode_id"),
    )

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id"), nullable=False)
    neighbor_id: Mapped[str] = mapped_column(String(45), nullable=False)
    interface_id: Mapped[int | None] = mapped_column(ForeignKey("interfaces.id"), nullable=True)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    episode_id: Mapped[str | None] = mapped_column(String(96), ForeignKey("episodes.id"), nullable=True)


class FeatureWindow(Base):
    __tablename__ = "feature_windows"

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    episode_id: Mapped[str | None] = mapped_column(String(96), ForeignKey("episodes.id"), nullable=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    feature_version: Mapped[str] = mapped_column(String(32), nullable=False)
    features_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    label: Mapped[str | None] = mapped_column(String(64), nullable=True)


class Prediction(Base):
    __tablename__ = "predictions"

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    window_id: Mapped[int] = mapped_column(ForeignKey("feature_windows.id"), nullable=False)
    model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    predicted_class: Mapped[str] = mapped_column(String(64), nullable=False)
    probabilities_json: Mapped[dict[str, float]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_status_opened_at", "status", "opened_at"),)

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="warning")
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    topology_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    episode_id: Mapped[str | None] = mapped_column(String(96), ForeignKey("episodes.id"), nullable=True)
    predicted_class: Mapped[str | None] = mapped_column(String(64), nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)


class IncidentTransition(Base):
    __tablename__ = "incident_transitions"

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), nullable=False)
    from_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    to_status: Mapped[str] = mapped_column(String(32), nullable=False)
    actor: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    transitioned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


class IncidentEvidence(Base):
    __tablename__ = "incident_evidence"

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), nullable=False)
    event_id: Mapped[int | None] = mapped_column(ForeignKey("events.id"), nullable=True)
    probe_id: Mapped[int | None] = mapped_column(ForeignKey("probe_results.id"), nullable=True)
    relation: Mapped[str] = mapped_column(String(64), nullable=False)
    weight: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)


class IncidentCandidate(Base):
    __tablename__ = "incident_candidates"

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), nullable=False)
    node_id: Mapped[int] = mapped_column(ForeignKey("devices.id"), nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    term_breakdown_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    rank: Mapped[int] = mapped_column(Integer, nullable=False)


class ModelRecord(Base):
    __tablename__ = "models"

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    version: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    trained_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    metrics_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    artifact_path: Mapped[str] = mapped_column(Text, nullable=False)


class Evaluation(Base):
    __tablename__ = "evaluations"

    id: Mapped[int] = mapped_column(PK_INT, primary_key=True, autoincrement=True)
    model_version: Mapped[str] = mapped_column(String(64), ForeignKey("models.version"), nullable=False)
    holdout_type: Mapped[str] = mapped_column(String(64), nullable=False)
    metric_name: Mapped[str] = mapped_column(String(64), nullable=False)
    value: Mapped[float] = mapped_column(Float, nullable=False)
