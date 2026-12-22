"""Adapter for the common CICIDS2017 machine-learning CSV column names."""

from __future__ import annotations

from pathlib import Path
from collections import defaultdict, deque

import pandas as pd

from .features import FEATURE_COLUMNS, normalize_label

COLUMN_MAP = {
    "Flow Duration": "duration_microseconds",
    "Total Fwd Packets": "orig_pkts",
    "Total Backward Packets": "resp_pkts",
    "Total Length of Fwd Packets": "orig_bytes",
    "Total Length of Bwd Packets": "resp_bytes",
    "Destination Port": "resp_port",
    "Protocol": "proto_num",
    "Label": "label",
}


def convert_cicids_csv(input_path: str | Path, output_path: str | Path) -> pd.DataFrame:
    data = pd.read_csv(input_path, low_memory=False)
    data.columns = [str(column).strip() for column in data.columns]
    missing = set(COLUMN_MAP) - set(data.columns)
    if missing:
        raise ValueError(f"CICIDS CSV is missing expected columns: {sorted(missing)}")
    output = pd.DataFrame()
    output["duration"] = pd.to_numeric(data["Flow Duration"], errors="coerce").fillna(0) / 1_000_000.0
    output["orig_pkts"] = data["Total Fwd Packets"]
    output["resp_pkts"] = data["Total Backward Packets"]
    output["orig_bytes"] = data["Total Length of Fwd Packets"]
    output["resp_bytes"] = data["Total Length of Bwd Packets"]
    output["resp_port"] = data["Destination Port"]
    output["proto_num"] = data["Protocol"]
    # Derive a 60-second per-source connection count where the CSV variant has
    # both Source IP and Timestamp. Some preprocessed CICIDS files omit these
    # fields; in that case use 0 and document the feature limitation.
    output["src_conn_rate"] = 0.0
    if "Source IP" in data.columns and "Timestamp" in data.columns:
        parsed_time = pd.to_datetime(data["Timestamp"], errors="coerce")
        working = pd.DataFrame({
            "source": data["Source IP"].astype(str),
            "timestamp": parsed_time,
            "original_index": range(len(data)),
        }).dropna(subset=["timestamp"]).sort_values("timestamp")
        recent: dict[str, deque[pd.Timestamp]] = defaultdict(deque)
        rates = [0.0] * len(data)
        for row in working.itertuples(index=False):
            history = recent[row.source]
            history.append(row.timestamp)
            while history and (row.timestamp - history[0]).total_seconds() > 60.0:
                history.popleft()
            rates[row.original_index] = float(len(history))
        output["src_conn_rate"] = rates
    output["label"] = data["Label"].map(normalize_label)
    output = output[FEATURE_COLUMNS + ["label"]].replace([float("inf"), float("-inf")], 0).fillna(0)
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    output.to_csv(destination, index=False)
    return output
