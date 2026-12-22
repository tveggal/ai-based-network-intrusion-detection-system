"""Apply trained network models to Zeek connection records."""

from __future__ import annotations

from pathlib import Path

import joblib
import pandas as pd

from .features import FEATURE_COLUMNS, clean_feature_frame
from .zeek_parser import load_zeek_jsonl


def detect_zeek_file(zeek_path: str | Path, model_path: str | Path, output_path: str | Path) -> pd.DataFrame:
    frame = load_zeek_jsonl(zeek_path)
    if frame.empty:
        raise ValueError("Zeek log contains no connection records")
    bundle = joblib.load(model_path)
    features = clean_feature_frame(frame)
    rf = bundle["random_forest"]
    isolation = bundle["isolation_forest"]

    predicted = rf.predict(features)
    probabilities = rf.predict_proba(features)
    classes = list(rf.classes_)
    suspicious_index = classes.index("SUSPICIOUS") if "SUSPICIOUS" in classes else None
    confidence = probabilities[:, suspicious_index] if suspicious_index is not None else [0.0] * len(frame)
    anomaly_values = isolation.named_steps["model"].predict(isolation.named_steps["scaler"].transform(features))
    anomaly_score = isolation.decision_function(features)

    result = frame.copy()
    result["ml_prediction"] = predicted
    result["suspicious_probability"] = confidence
    result["is_anomaly"] = anomaly_values == -1
    result["anomaly_score"] = anomaly_score
    result["alert"] = (result["ml_prediction"] == "SUSPICIOUS") | result["is_anomaly"]
    result["alert_reason"] = result.apply(
        lambda row: "; ".join(
            reason for condition, reason in [
                (row["ml_prediction"] == "SUSPICIOUS", "Random Forest classified flow as suspicious"),
                (bool(row["is_anomaly"]), "Isolation Forest flagged flow as anomalous"),
            ] if condition
        ) or "No alert",
        axis=1,
    )
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    result.to_csv(destination, index=False)
    return result
