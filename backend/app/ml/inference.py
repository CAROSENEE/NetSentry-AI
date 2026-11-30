import json
import logging
from collections import defaultdict
from functools import lru_cache

import joblib
import pandas as pd

from app.core.config import get_settings
from app.detection.rules import Detection
from app.network.flows import FLOW_FEATURES, Flow

logger = logging.getLogger("netsentry")
MAX_ML_ALERTS = 50


@lru_cache
def load_model():
    s = get_settings()
    if not s.model_path.exists() or not s.model_meta_path.exists():
        return None, None
    try:
        model, meta = joblib.load(s.model_path), json.loads(s.model_meta_path.read_text())
        if not set(meta.get("features", [])) <= set(FLOW_FEATURES):
            logger.error("Model uses features this version cannot compute; retrain. ML disabled.")
            return None, None
        return model, meta
    except Exception:
        logger.exception("Failed to load model; ML disabled.")
        return None, None


def reload_model():
    load_model.cache_clear()


def model_status() -> dict:
    model, meta = load_model()
    if model is None:
        return {"ml_available": False, "detection_mode": "rule-based",
                "message": "No trained model installed. All alerts come from transparent rules, not machine learning."}
    best = next((r for r in meta["comparison"] if r["model"] == meta["model_name"]), {})
    return {"ml_available": True, "detection_mode": "rules + ML", "model_name": meta["model_name"], "trained_at": meta["trained_at"],
            "dataset": meta["dataset"], "schema": meta["schema"], "n_samples": meta["n_samples"], "classes": meta["classes"],
            "features": meta["features"], "comparison": meta["comparison"], "best": best, "notes": meta.get("notes", []),
            "message": "Rule-based detection plus ML flow classification."}


def ml_detections(flows: list[Flow]) -> tuple[list[Detection], dict]:
    model, meta = load_model()
    if model is None or not flows:
        return [], {"ml": False, "ml_model": None, "ml_flows_classified": 0}
    feats = meta["features"]
    X = pd.DataFrame([f.features() for f in flows], columns=FLOW_FEATURES)[feats]
    proba = model.predict_proba(X)
    classes = list(model.classes_)
    groups: dict = defaultdict(list)
    for flow, row in zip(flows, proba):
        i = int(row.argmax())
        if classes[i] != "Benign":
            groups[(flow.src, flow.dst, classes[i])].append((flow, float(row[i])))
    dets = []
    for (src, dst, label), items in sorted(groups.items(), key=lambda kv: -len(kv[1]))[:MAX_ML_ALERTS]:
        mean_p = sum(p for _, p in items) / len(items)
        first = min(f.first_ts for f, _ in items)
        dets.append(Detection(
            "ml_flow_classifier", label, "High" if mean_p >= 0.9 else "Medium", src, dst, items[0][0].proto, first,
            f"ML model ({meta['model_name']}) classified {len(items)} flow(s) from {src} to {dst} as '{label}' "
            f"(mean model score {mean_p:.2f}, uncalibrated). Trained on {meta['dataset']}; flow features are approximations of the training "
            "dataset's, so verify before acting.",
            {"flows": len(items), "mean_model_score": round(mean_p, 3), "model": meta["model_name"], "example_dst_ports": sorted({f.dport for f, _ in items})[:8]},
            src, dst))
    return dets, {"ml": True, "ml_model": meta["model_name"], "ml_flows_classified": len(flows)}
