"""Train and compare intrusion-classification models on a public flow dataset.

    python -m app.ml.train --dataset ../datasets/cic-ids2017/   (a CSV file or a folder of CSVs)

Nothing is hard-coded: every metric is computed on a stratified hold-out split of YOUR dataset and
written to trained_models/model_meta.json. The best model by macro-F1 is saved.
"""
import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from app.core.config import get_settings
from app.ml.schema import build_training_frame, normalize_col


def candidate_models(trees: int):
    return {
        "Random Forest": RandomForestClassifier(n_estimators=trees, n_jobs=-1, random_state=42, class_weight="balanced_subsample"),
        "Gradient Boosting (hist)": HistGradientBoostingClassifier(max_iter=100, random_state=42, class_weight="balanced"),
        "Decision Tree": DecisionTreeClassifier(max_depth=20, random_state=42, class_weight="balanced"),
        "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=300, class_weight="balanced")),
    }


def load_csvs(path: Path) -> pd.DataFrame:
    files = sorted(path.glob("*.csv")) if path.is_dir() else [path]
    if not files:
        sys.exit(f"No CSV files found in {path}")
    frames = []
    for f in files:
        print(f"Reading {f.name} ...")
        frames.append(pd.read_csv(f, low_memory=False, encoding_errors="replace"))
    return pd.concat(frames, ignore_index=True)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True, type=Path)
    ap.add_argument("--schema", choices=["auto", "cic", "unsw"], default="auto")
    ap.add_argument("--max-rows", type=int, default=200_000, help="random subsample for speed (0 = use everything)")
    ap.add_argument("--min-class-samples", type=int, default=50)
    ap.add_argument("--trees", type=int, default=150)
    ap.add_argument("--list-columns", action="store_true")
    ap.add_argument("--out-model", type=Path)
    ap.add_argument("--out-meta", type=Path)
    args = ap.parse_args(argv)

    if not args.dataset.exists():
        sys.exit(f"Dataset not found: {args.dataset}. See docs/DATASET.md.")
    df = load_csvs(args.dataset)
    if args.list_columns:
        print([normalize_col(c) for c in df.columns])
        return
    try:
        X, y, features, schema, notes = build_training_frame(df, args.schema)
    except ValueError as e:
        sys.exit(str(e))
    del df
    if args.max_rows and len(X) > args.max_rows:
        idx = X.sample(args.max_rows, random_state=42).index
        X, y = X.loc[idx], y.loc[idx]
        notes.append(f"Random subsample of {args.max_rows:,} rows used.")
    counts = y.value_counts()
    rare = counts[counts < args.min_class_samples].index.tolist()
    if rare:
        keep = ~y.isin(rare)
        X, y = X[keep], y[keep]
        notes.append(f"Dropped classes with < {args.min_class_samples} samples: {rare}")
    if y.nunique() < 2:
        sys.exit("Need at least two classes with enough samples (e.g. Benign and at least one attack class).")

    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.25, stratify=y, random_state=42)
    results, fitted = [], {}
    for name, model in candidate_models(args.trees).items():
        print(f"Training {name} ...")
        t0 = time.time()
        model.fit(X_tr, y_tr)
        train_s = time.time() - t0
        pred = model.predict(X_te)
        results.append({
            "model": name, "accuracy": round(accuracy_score(y_te, pred), 4),
            "macro_precision": round(precision_score(y_te, pred, average="macro", zero_division=0), 4),
            "macro_recall": round(recall_score(y_te, pred, average="macro", zero_division=0), 4),
            "macro_f1": round(f1_score(y_te, pred, average="macro", zero_division=0), 4),
            "weighted_f1": round(f1_score(y_te, pred, average="weighted", zero_division=0), 4),
            "train_seconds": round(train_s, 1),
        })
        fitted[name] = (model, pred)
    best = max(results, key=lambda r: r["macro_f1"])
    model, pred = fitted[best["model"]]
    labels = sorted(y.unique())
    meta = {
        "model_name": best["model"], "selected_by": "macro_f1 on hold-out split",
        "trained_at": datetime.now(timezone.utc).isoformat(), "schema": schema,
        "dataset": args.dataset.name, "n_samples": int(len(X)), "n_train": int(len(X_tr)), "n_test": int(len(X_te)),
        "class_counts": {k: int(v) for k, v in y.value_counts().items()}, "classes": labels, "features": features,
        "comparison": sorted(results, key=lambda r: -r["macro_f1"]),
        "classification_report": classification_report(y_te, pred, output_dict=True, zero_division=0),
        "confusion_matrix": {"labels": labels, "matrix": confusion_matrix(y_te, pred, labels=labels).tolist()},
        "notes": notes + ["Flow features computed from PCAPs by NetSentry approximate CICFlowMeter's; expect a distribution gap on your own traffic.",
                          "Probabilities are not calibrated. Metrics describe this dataset's hold-out split only."],
    }
    s = get_settings()
    mp, metap = args.out_model or s.model_path, args.out_meta or s.model_meta_path
    mp.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, mp)
    metap.write_text(json.dumps(meta, indent=2))
    print(pd.DataFrame(results).to_string(index=False))
    print(f"\nBest: {best['model']}\nSaved model -> {mp}\nSaved metadata -> {metap}")


if __name__ == "__main__":
    main()
