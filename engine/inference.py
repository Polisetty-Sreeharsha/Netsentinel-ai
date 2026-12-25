from __future__ import annotations

import argparse
from datetime import datetime, timedelta
import logging
from pathlib import Path
import signal
import time
from typing import Any

import joblib
import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from collectors.common import read_active_episode_id, utc_now
from engine.incidents import process_prediction
from engine.topology_rca import rank_root_causes
from fault_injector.config import load_config
from features.extractor import _db_ts, as_utc, build_window_features, FEATURE_VERSION
from storage.db import create_db_engine, init_db
from storage.models import (
    Episode,
    Event,
    FeatureWindow,
    InterfaceMetric,
    ModelRecord,
    OspfNeighbor,
    Prediction,
    ProbeResult,
)


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("inference")


def load_model_bundle(
    session: Session,
    *,
    model_version: str | None = None,
    artifact_path: str | None = None,
) -> dict[str, Any]:
    if artifact_path:
        return joblib.load(artifact_path)
    stmt = select(ModelRecord)
    if model_version:
        stmt = stmt.where(ModelRecord.version == model_version)
    else:
        stmt = stmt.order_by(ModelRecord.trained_at.desc()).limit(1)
    rec = session.scalar(stmt)
    if rec is None:
        raise RuntimeError("No trained ModelRecord found in DB. Run 'python -m ml.train' first.")
    path = Path(rec.artifact_path)
    if not path.exists():
        raise RuntimeError(f"Model artifact missing at {path}")
    return joblib.load(path)


def evaluate_window(
    session: Session,
    bundle: dict[str, Any],
    *,
    window_start: datetime,
    window_end: datetime,
    expected_routers: int,
    topology_version: int,
    healthy_streak: int,
    episode_id: str | None = None,
    feature_version: str = f"{FEATURE_VERSION}_live",
    resolve_healthy_streak: int = 2,
    require_probes: bool = False,
    require_metrics: bool = False,
) -> dict[str, Any]:
    is_sqlite = session.bind is not None and session.bind.dialect.name == "sqlite"
    lo, hi = _db_ts(window_start, is_sqlite), _db_ts(window_end, is_sqlite)

    events = session.scalars(select(Event).where(Event.observed_at >= lo, Event.observed_at <= hi)).all()
    probes = session.scalars(select(ProbeResult).where(ProbeResult.observed_at >= lo, ProbeResult.observed_at <= hi)).all()
    metrics = session.scalars(select(InterfaceMetric).where(InterfaceMetric.observed_at >= lo, InterfaceMetric.observed_at <= hi)).all()
    ospf = session.scalars(select(OspfNeighbor).where(OspfNeighbor.observed_at >= lo, OspfNeighbor.observed_at <= hi)).all()

    if (not probes and not metrics) or (require_probes and not probes) or (require_metrics and not metrics):
        return {
            "skipped": True,
            "skip_reason": "warmup_missing_stream" if (probes or metrics) else "no_data",
            "has_probes": bool(probes),
            "has_metrics": bool(metrics),
            "healthy_streak": healthy_streak,
        }

    feats = build_window_features(events=events, probes=probes, metrics=metrics, ospf_rows=ospf)
    feature_names: list[str] = bundle["feature_names"]
    X = np.array([[float(feats.get(k, 0.0)) for k in feature_names]], dtype=float)
    model = bundle["model"]
    probs_raw = model.predict_proba(X)[0]
    classes = [str(c) for c in model.classes_]
    probs = {c: round(float(p), 4) for c, p in zip(classes, probs_raw)}
    best_idx = int(np.argmax(probs_raw))
    pred_class = classes[best_idx]
    confidence = float(probs_raw[best_idx])

    fw = FeatureWindow(
        episode_id=episode_id,
        window_start=window_start,
        feature_version=feature_version,
        features_json=feats,
        label=None,
    )
    session.add(fw)
    session.flush()
    session.add(
        Prediction(
            window_id=fw.id,
            model_version=bundle["version"],
            predicted_class=pred_class,
            probabilities_json=probs,
        )
    )
    session.commit()

    candidates = []
    if pred_class != "healthy":
        candidates = rank_root_causes(
            session,
            events=events,
            probes=probes,
            metrics=metrics,
            ospf_rows=ospf,
            topology_version=topology_version,
        )

    inc, action, new_streak = process_prediction(
        session,
        observed_at=window_end,
        predicted_class=pred_class,
        confidence=confidence,
        features=feats,
        events=events,
        probes=probes,
        candidates=candidates,
        healthy_streak=healthy_streak,
        expected_routers=expected_routers,
        topology_version=topology_version,
        episode_id=episode_id,
        resolve_healthy_streak=resolve_healthy_streak,
    )
    return {
        "skipped": False,
        "window_end": window_end.isoformat(),
        "predicted_class": pred_class,
        "confidence": round(confidence, 4),
        "action": action,
        "incident_id": inc.id if inc else None,
        "incident_status": inc.status if inc else None,
        "top_candidates": [(c["device_name"], c["score"]) for c in candidates[:3]],
        "has_probes": bool(probes),
        "has_metrics": bool(metrics),
        "healthy_streak": new_streak,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Live or episode-replay inference & RCA engine")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--database-url", default=None)
    parser.add_argument("--model-version", default=None)
    parser.add_argument("--artifact", default=None)
    parser.add_argument("--window-s", type=int, default=15)
    parser.add_argument("--step-s", type=int, default=5)
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--resolve-streak", type=int, default=2)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--replay-episode", default=None)
    parser.add_argument("--replay-tail-s", type=int, default=45)
    args = parser.parse_args()

    cfg = load_config(args.config)
    engine = create_db_engine(args.database_url)
    sf = init_db(engine)
    with sf() as s:
        bundle = load_model_bundle(s, model_version=args.model_version, artifact_path=args.artifact)
    logger.info("Loaded model %s", bundle["version"])

    if args.replay_episode:
        streak = 0
        with sf() as s:
            ep = s.get(Episode, args.replay_episode)
            if ep is None or ep.ended_at is None:
                raise RuntimeError(f"Episode {args.replay_episode!r} not found or incomplete.")
            start = as_utc(ep.started_at)
            end = as_utc(ep.ended_at) + timedelta(seconds=args.replay_tail_s)
            ws = start
            while ws + timedelta(seconds=args.window_s) <= end:
                we = ws + timedelta(seconds=args.window_s)
                res = evaluate_window(
                    s,
                    bundle,
                    window_start=ws,
                    window_end=we,
                    expected_routers=len(cfg.routers),
                    topology_version=cfg.topology_version,
                    healthy_streak=streak,
                    episode_id=ep.id,
                    feature_version=f"{FEATURE_VERSION}_replay",
                    resolve_healthy_streak=args.resolve_streak,
                )
                streak = res["healthy_streak"]
                if not res["skipped"]:
                    logger.info(
                        "[replay %s] pred=%s (%.2f) action=%s inc=%s(%s) top=%s",
                        res["window_end"][11:19],
                        res["predicted_class"],
                        res["confidence"],
                        res["action"],
                        res["incident_id"],
                        res["incident_status"],
                        res["top_candidates"],
                    )
                ws += timedelta(seconds=args.step_s)
        return 0

    stop = False

    def _sig(_signum: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)
    streak = 0
    seen_probes = False
    seen_metrics = False
    while not stop:
        now = utc_now()
        ep_id = read_active_episode_id(cfg.runs_dir)
        with sf() as s:
            res = evaluate_window(
                s,
                bundle,
                window_start=now - timedelta(seconds=args.window_s),
                window_end=now,
                expected_routers=len(cfg.routers),
                topology_version=cfg.topology_version,
                healthy_streak=streak,
                episode_id=ep_id,
                resolve_healthy_streak=args.resolve_streak,
                require_probes=not seen_probes,
                require_metrics=not seen_metrics,
            )
            streak = res["healthy_streak"]
        seen_probes = seen_probes or bool(res.get("has_probes"))
        seen_metrics = seen_metrics or bool(res.get("has_metrics"))
        if res["skipped"]:
            if res.get("skip_reason") == "warmup_missing_stream":
                logger.info(
                    "Warmup skip (has_probes=%s has_metrics=%s) — waiting for initial collector ticks",
                    res.get("has_probes"),
                    res.get("has_metrics"),
                )
        else:
            logger.info(
                "Live pred=%s (%.2f) action=%s inc=%s(%s) top=%s",
                res["predicted_class"],
                res["confidence"],
                res["action"],
                res["incident_id"],
                res["incident_status"],
                res["top_candidates"],
            )
        if args.once:
            break
        time.sleep(args.interval)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
