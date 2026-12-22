"""Command-line interface for network intrusion detection."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .cicids import convert_cicids_csv
from .detect import detect_zeek_file
from .models import train_models


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="ML-based network intrusion detection demo")
    sub = parser.add_subparsers(dest="command", required=True)

    train = sub.add_parser("train", help="Train Random Forest and Isolation Forest")
    train.add_argument("--input", default="data/demo_flows.csv")
    train.add_argument("--model-dir", default="models")

    detect = sub.add_parser("detect", help="Detect suspicious flows in Zeek JSON conn.log")
    detect.add_argument("--input", default="data/demo_zeek_conn.jsonl")
    detect.add_argument("--model", default="models/network_ids.joblib")
    detect.add_argument("--output", default="output/alerts.csv")

    convert = sub.add_parser("convert-cicids", help="Convert a CICIDS2017 CSV to the project schema")
    convert.add_argument("--input", required=True)
    convert.add_argument("--output", default="data/cicids_flows.csv")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    if args.command == "train":
        metrics = train_models(args.input, args.model_dir)
        print(json.dumps(metrics, indent=2))
        print(f"Model saved to {Path(args.model_dir) / 'network_ids.joblib'}")
    elif args.command == "detect":
        model_path = Path(args.model)
        if not model_path.exists():
            raise SystemExit("Model not found. Run: python -m netids.cli train")
        result = detect_zeek_file(args.input, args.model, args.output)
        print(f"Analyzed {len(result)} flows; generated {int(result['alert'].sum())} alerts.")
        print(f"Alert report: {args.output}")
        print(result[result["alert"]][["src_ip", "dst_ip", "resp_port", "ml_prediction", "is_anomaly", "alert_reason"]].to_string(index=False))
    elif args.command == "convert-cicids":
        result = convert_cicids_csv(args.input, args.output)
        print(f"Converted {len(result)} rows to {args.output}")


if __name__ == "__main__":
    main()
