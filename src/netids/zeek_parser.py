"""Convert Zeek JSON conn.log records into the project's flow feature schema."""

from __future__ import annotations

import json
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

import pandas as pd

from .features import FEATURE_COLUMNS, clean_feature_frame

PROTO_NUMBERS = {"icmp": 1, "tcp": 6, "udp": 17}


def _number(value: Any, default: float = 0.0) -> float:
    if value in (None, "", "-"):
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def parse_zeek_records(records: list[dict[str, Any]], window_seconds: float = 60.0) -> pd.DataFrame:
    """Parse Zeek conn.log JSON records and derive per-origin connection rate.

    Input records should be ordered by timestamp. They are sorted internally
    when all rows have timestamps. `src_conn_rate` is the count of connections
    from the same origin in the preceding rolling window, including the row.
    """
    normalized = sorted(records, key=lambda row: _number(row.get("ts"), 0.0))
    recent: dict[str, deque[float]] = defaultdict(deque)
    rows: list[dict[str, Any]] = []

    for index, record in enumerate(normalized):
        timestamp = _number(record.get("ts"), float(index))
        src_ip = str(record.get("id.orig_h") or "unknown")
        dst_ip = str(record.get("id.resp_h") or "unknown")
        source_history = recent[src_ip]
        source_history.append(timestamp)
        while source_history and timestamp - source_history[0] > window_seconds:
            source_history.popleft()

        proto = str(record.get("proto", "")).lower()
        proto_num = PROTO_NUMBERS.get(proto, _number(record.get("ip_proto"), 0.0))
        rows.append(
            {
                "timestamp": timestamp,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "duration": _number(record.get("duration")),
                "orig_bytes": _number(record.get("orig_bytes")),
                "resp_bytes": _number(record.get("resp_bytes")),
                "orig_pkts": _number(record.get("orig_pkts")),
                "resp_pkts": _number(record.get("resp_pkts")),
                "resp_port": _number(record.get("id.resp_p")),
                "proto_num": proto_num,
                "src_conn_rate": float(len(source_history)),
            }
        )

    metadata_columns = ["timestamp", "src_ip", "dst_ip"]
    if not rows:
        return pd.DataFrame(columns=metadata_columns + FEATURE_COLUMNS)
    frame = pd.DataFrame(rows)
    features = clean_feature_frame(frame)
    return pd.concat([frame[metadata_columns].reset_index(drop=True), features.reset_index(drop=True)], axis=1)


def load_zeek_jsonl(path: str | Path) -> pd.DataFrame:
    input_path = Path(path)
    if not input_path.is_file():
        raise FileNotFoundError(f"Zeek conn.log not found: {input_path}")
    records: list[dict[str, Any]] = []
    with input_path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON at line {line_number}: {exc}") from exc
            if not isinstance(record, dict):
                raise ValueError(f"Expected a JSON object at line {line_number}")
            records.append(record)
    return parse_zeek_records(records)
