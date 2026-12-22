"""Generate a reproducible synthetic flow dataset for an offline demo.

These records are illustrative, not captured attack traffic and not a benchmark.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "demo_flows.csv"


def generate(seed: int = 42, rows_per_class: int = 500) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    rows = []
    # Benign flows: broad but moderate connection volumes and rates.
    for _ in range(rows_per_class):
        rows.append({
            "duration": float(np.clip(rng.lognormal(-0.1, 1.0), 0.01, 120)),
            "orig_bytes": int(np.clip(rng.lognormal(6.2, 1.2), 20, 150000)),
            "resp_bytes": int(np.clip(rng.lognormal(6.7, 1.3), 20, 250000)),
            "orig_pkts": int(np.clip(rng.poisson(8) + 1, 1, 500)),
            "resp_pkts": int(np.clip(rng.poisson(10) + 1, 1, 700)),
            "resp_port": int(rng.choice([53, 80, 123, 443, 22, 8080], p=[.12, .18, .05, .45, .12, .08])),
            "proto_num": int(rng.choice([6, 17], p=[.82, .18])),
            "src_conn_rate": int(np.clip(rng.poisson(4) + 1, 1, 18)),
            "label": "BENIGN",
        })
    # Suspicious flows: high-rate short connections and/or unusually high volume.
    for i in range(rows_per_class):
        if i % 2 == 0:
            row = {
                "duration": float(rng.uniform(0.001, 0.15)),
                "orig_bytes": int(rng.integers(20, 250)),
                "resp_bytes": int(rng.integers(0, 180)),
                "orig_pkts": int(rng.integers(1, 4)),
                "resp_pkts": int(rng.integers(0, 3)),
                "resp_port": int(rng.integers(1, 65536)),
                "proto_num": int(rng.choice([6, 17])),
                "src_conn_rate": int(rng.integers(25, 180)),
            }
        else:
            row = {
                "duration": float(rng.uniform(0.05, 4.0)),
                "orig_bytes": int(rng.integers(30000, 1800000)),
                "resp_bytes": int(rng.integers(0, 1000)),
                "orig_pkts": int(rng.integers(80, 1500)),
                "resp_pkts": int(rng.integers(0, 15)),
                "resp_port": int(rng.choice([80, 443, 8080])),
                "proto_num": 6,
                "src_conn_rate": int(rng.integers(15, 100)),
            }
        row["label"] = "SUSPICIOUS"
        rows.append(row)
    frame = pd.DataFrame(rows)
    return frame.sample(frac=1.0, random_state=seed).reset_index(drop=True)


if __name__ == "__main__":
    frame = generate()
    frame.to_csv(OUT, index=False)
    print(f"Wrote {len(frame)} synthetic flow rows to {OUT}")
