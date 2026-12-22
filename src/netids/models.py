"""Supervised Random Forest and benign-baseline Isolation Forest models."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from .features import FEATURE_COLUMNS, LABEL_COLUMN, clean_feature_frame, normalize_label


def train_models(input_csv: str | Path, model_dir: str | Path) -> dict[str, Any]:
    data = pd.read_csv(input_csv)
    missing = set(FEATURE_COLUMNS + [LABEL_COLUMN]) - set(data.columns)
    if missing:
        raise ValueError(f"Training CSV is missing columns: {sorted(missing)}")
    data = data.dropna(subset=[LABEL_COLUMN]).copy()
    y = data[LABEL_COLUMN].map(normalize_label)
    X = clean_feature_frame(data)
    if y.nunique() < 2:
        raise ValueError("Training data must contain both BENIGN and SUSPICIOUS examples")
    if y.value_counts().min() < 2:
        raise ValueError("At least two rows per class are required for stratified evaluation")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )
    rf = RandomForestClassifier(
        n_estimators=250,
        max_depth=None,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(X_train, y_train)
    predictions = rf.predict(X_test)

    metrics = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision_suspicious": float(precision_score(y_test, predictions, pos_label="SUSPICIOUS", zero_division=0)),
        "recall_suspicious": float(recall_score(y_test, predictions, pos_label="SUSPICIOUS", zero_division=0)),
        "f1_suspicious": float(f1_score(y_test, predictions, pos_label="SUSPICIOUS", zero_division=0)),
        "confusion_matrix_labels": ["BENIGN", "SUSPICIOUS"],
        "confusion_matrix": confusion_matrix(y_test, predictions, labels=["BENIGN", "SUSPICIOUS"]).tolist(),
        "classification_report": classification_report(y_test, predictions, output_dict=True, zero_division=0),
        "evaluation_rows": int(len(y_test)),
        "training_rows": int(len(y_train)),
        "feature_columns": FEATURE_COLUMNS,
        "note": "Metrics on bundled synthetic demonstration data are not evidence of real-world detection performance.",
    }

    benign_X = X[y == "BENIGN"]
    if len(benign_X) < 10:
        raise ValueError("At least 10 BENIGN rows are required to train the anomaly detector")
    isolation = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            ("model", IsolationForest(n_estimators=200, contamination=0.05, random_state=42)),
        ]
    )
    isolation.fit(benign_X)

    destination = Path(model_dir)
    destination.mkdir(parents=True, exist_ok=True)
    joblib.dump({"random_forest": rf, "isolation_forest": isolation, "feature_columns": FEATURE_COLUMNS}, destination / "network_ids.joblib")
    (destination / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics
