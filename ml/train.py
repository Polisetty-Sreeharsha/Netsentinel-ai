from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sqlalchemy import select
from sqlalchemy.orm import Session

from storage.db import create_db_engine, init_db
from storage.models import Episode, Evaluation, FeatureWindow, ModelRecord


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("ml_train")


def split_episode_ids(
    ep_to_tag: dict[str, str],
    ep_to_class: dict[str, str],
) -> tuple[set[str], set[str], dict[str, set[str]]]:
    holdouts: dict[str, set[str]] = defaultdict(set)
    train_ids: set[str] = set()
    val_ids: set[str] = set()

    pool_by_class: dict[str, list[str]] = defaultdict(list)
    for ep_id, tag in sorted(ep_to_tag.items()):
        if tag in {"param_holdout", "time_holdout", "unseen_unknown", "topo_v2"}:
            holdouts[tag].add(ep_id)
        elif tag == "val":
            val_ids.add(ep_id)
        elif tag == "train":
            train_ids.add(ep_id)
        else:
            pool_by_class[ep_to_class[ep_id]].append(ep_id)

    for _cls, eps in pool_by_class.items():
        if len(eps) == 1:
            train_ids.add(eps[0])
        else:
            train_ids.update(eps[:-1])
            val_ids.add(eps[-1])

    # Fallback if no explicit 'val' episodes exist for a class
    if not val_ids:
        by_cls: dict[str, list[str]] = defaultdict(list)
        for ep_id in sorted(train_ids):
            by_cls[ep_to_class[ep_id]].append(ep_id)
        for eps in by_cls.values():
            if len(eps) >= 2:
                ep = eps[-1]
                train_ids.remove(ep)
                val_ids.add(ep)

    assert not (train_ids & val_ids), "Episode leakage detected between train and val!"
    return train_ids, val_ids, dict(holdouts)


def _vectorize(rows: list[FeatureWindow], feature_names: list[str]) -> tuple[np.ndarray, np.ndarray]:
    X = np.array([[float(r.features_json.get(k, 0.0)) for k in feature_names] for r in rows], dtype=float)
    y = np.array([str(r.label) for r in rows])
    return X, y


def train_and_evaluate(
    session: Session,
    *,
    feature_version: str = "v1",
    artifacts_dir: Path = Path("ml/artifacts"),
    save_to_db: bool = True,
) -> dict[str, Any]:
    windows = session.scalars(
        select(FeatureWindow).where(
            FeatureWindow.feature_version == feature_version,
            FeatureWindow.label.is_not(None),
            FeatureWindow.episode_id.is_not(None),
        )
    ).all()
    if not windows:
        raise RuntimeError(f"No feature windows found for feature_version={feature_version!r}.")

    ep_ids_present = sorted({str(w.episode_id) for w in windows})
    episodes = session.scalars(select(Episode).where(Episode.id.in_(ep_ids_present))).all()
    ep_to_tag = {e.id: e.split_tag for e in episodes if e.split_tag != "manual"}
    ep_to_class = {e.id: e.fault_class for e in episodes if e.split_tag != "manual"}
    windows = [w for w in windows if w.episode_id in ep_to_tag]
    if not windows:
        raise RuntimeError("No labeled windows from non-manual episodes (run dataset_runner first).")

    train_ids, val_ids, holdouts = split_episode_ids(ep_to_tag, ep_to_class)
    train_rows = [w for w in windows if w.episode_id in train_ids]
    val_rows = [w for w in windows if w.episode_id in val_ids]
    if not train_rows or not val_rows:
        raise RuntimeError(f"Need both train and val windows (got train={len(train_rows)}, val={len(val_rows)}).")

    feature_names = sorted(train_rows[0].features_json.keys())
    X_train, y_train = _vectorize(train_rows, feature_names)
    X_val, y_val = _vectorize(val_rows, feature_names)
    logger.info("Train windows=%d %s | Val windows=%d %s",
                len(y_train), dict(Counter(y_train)), len(y_val), dict(Counter(y_val)))

    candidates = {
        "logreg_balanced": Pipeline(
            [
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(max_iter=2000, class_weight="balanced", random_state=42)),
            ]
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=200,
            random_state=42,
            class_weight="balanced",
        ),
    }

    best_name = ""
    best_model: Any = None
    best_score = -1.0
    results: dict[str, Any] = {}
    labels_sorted = sorted(set(y_train) | set(y_val))

    for name, model in candidates.items():
        model.fit(X_train, y_train)
        preds = model.predict(X_val)
        macro_f1 = float(f1_score(y_val, preds, average="macro", zero_division=0))
        weighted_f1 = float(f1_score(y_val, preds, average="weighted", zero_division=0))
        report = classification_report(y_val, preds, labels=labels_sorted, output_dict=True, zero_division=0)
        cm = confusion_matrix(y_val, preds, labels=labels_sorted).tolist()
        results[name] = {
            "macro_f1": round(macro_f1, 4),
            "weighted_f1": round(weighted_f1, 4),
            "report": report,
            "confusion_matrix": cm,
            "labels": labels_sorted,
        }
        logger.info("Model %s -> val macro_f1=%.4f weighted_f1=%.4f", name, macro_f1, weighted_f1)
        if macro_f1 > best_score:
            best_score = macro_f1
            best_name = name
            best_model = model

    holdout_metrics: dict[str, dict[str, float]] = {}
    for h_tag, h_ids in holdouts.items():
        h_rows = [w for w in windows if w.episode_id in h_ids]
        if not h_rows:
            continue
        X_h, y_h = _vectorize(h_rows, feature_names)
        preds_h = best_model.predict(X_h)
        acc = float(np.mean(preds_h == y_h))
        mf1 = float(f1_score(y_h, preds_h, average="macro", zero_division=0))
        holdout_metrics[h_tag] = {"accuracy": round(acc, 4), "macro_f1": round(mf1, 4), "n_windows": float(len(y_h))}
        logger.info("Holdout %s -> accuracy=%.4f macro_f1=%.4f (n=%d)", h_tag, acc, mf1, len(y_h))

    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    version = f"{best_name}_{ts_tag}"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = artifacts_dir / f"{version}.joblib"
    payload = {
        "version": version,
        "algorithm": best_name,
        "feature_version": feature_version,
        "feature_names": feature_names,
        "model": best_model,
    }
    joblib.dump(payload, artifact_path)

    summary = {
        "version": version,
        "algorithm": best_name,
        "artifact_path": str(artifact_path),
        "val_macro_f1": results[best_name]["macro_f1"],
        "val_weighted_f1": results[best_name]["weighted_f1"],
        "candidates": results,
        "holdouts": holdout_metrics,
    }
    (artifacts_dir / f"{version}.metrics.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if save_to_db:
        session.add(
            ModelRecord(
                version=version,
                algorithm=best_name,
                metrics_json=summary,
                artifact_path=str(artifact_path),
            )
        )
        session.flush()
        session.add(Evaluation(model_version=version, holdout_type="val_episode", metric_name="macro_f1", value=results[best_name]["macro_f1"]))
        session.add(Evaluation(model_version=version, holdout_type="val_episode", metric_name="weighted_f1", value=results[best_name]["weighted_f1"]))
        for h_tag, hm in holdout_metrics.items():
            session.add(Evaluation(model_version=version, holdout_type=h_tag, metric_name="accuracy", value=hm["accuracy"]))
            session.add(Evaluation(model_version=version, holdout_type=h_tag, metric_name="macro_f1", value=hm["macro_f1"]))
        session.commit()

    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Train baseline fault classifiers with episode-grouped splits")
    parser.add_argument("--database-url", default=None)
    parser.add_argument("--feature-version", default="v1")
    parser.add_argument("--artifacts-dir", default="ml/artifacts")
    args = parser.parse_args()

    engine = create_db_engine(args.database_url)
    sf = init_db(engine)
    with sf() as session:
        summary = train_and_evaluate(
            session,
            feature_version=args.feature_version,
            artifacts_dir=Path(args.artifacts_dir),
        )
    print(json.dumps({
        "best_version": summary["version"],
        "algorithm": summary["algorithm"],
        "val_macro_f1": summary["val_macro_f1"],
        "val_weighted_f1": summary["val_weighted_f1"],
        "holdouts": summary["holdouts"],
        "artifact_path": summary["artifact_path"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
