"""Feature definitions and input validation shared by all data adapters."""

from __future__ import annotations

import numpy as np
import pandas as pd

FEATURE_COLUMNS = [
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
    "resp_port",
    "proto_num",
    "src_conn_rate",
]
LABEL_COLUMN = "label"


def clean_feature_frame(frame: pd.DataFrame) -> pd.DataFrame:
    missing = set(FEATURE_COLUMNS) - set(frame.columns)
    if missing:
        raise ValueError(f"Missing required feature columns: {sorted(missing)}")
    result = frame[FEATURE_COLUMNS].copy()
    for column in FEATURE_COLUMNS:
        result[column] = pd.to_numeric(result[column], errors="coerce")
    result = result.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    # Negative byte counts, durations, and packet counts are not meaningful.
    nonnegative = ["duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "src_conn_rate"]
    for column in nonnegative:
        result[column] = result[column].clip(lower=0)
    result["resp_port"] = result["resp_port"].clip(lower=0, upper=65535)
    result["proto_num"] = result["proto_num"].clip(lower=0, upper=255)
    return result.astype(float)


def normalize_label(value: object) -> str:
    text = str(value).strip().upper()
    if text in {"0", "BENIGN", "NORMAL", "FALSE", "NO", "LEGITIMATE"}:
        return "BENIGN"
    return "SUSPICIOUS"
