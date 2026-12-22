# Project 2 — ML-Based Network Intrusion Detection and Anomaly Analysis

A defensive network-monitoring college project that ingests Zeek `conn.log` JSON records, extracts flow-level features, and combines a supervised Random Forest classifier with an Isolation Forest anomaly detector.

> **Important scope note:** `data/demo_flows.csv` and `data/demo_zeek_conn.jsonl` are synthetic illustrative fixtures generated for an offline demonstration. They are not real captured attacks and are not a representative benchmark. Do not use their metrics as evidence of production performance. For a credible evaluation, train and test on public datasets such as CICIDS2017 and validate on separately captured traffic from an isolated lab.

## 1. What the project does

1. Accepts Zeek JSON `conn.log` records from a PCAP analysis or approved monitoring environment.
2. Extracts connection duration, bytes, packet counts, destination port, protocol number, and source connection rate.
3. Trains a supervised Random Forest model to classify flows as BENIGN or SUSPICIOUS.
4. Trains an Isolation Forest using benign training flows to identify deviations from the learned baseline.
5. Combines both model outputs into an alert decision and writes a CSV report.
6. Provides a Streamlit dashboard for reviewing flow predictions and alerts.
7. Includes an optional adapter for common CICIDS2017 machine-learning CSV column names.

The tool is for defensive traffic analysis. An alert is a model prediction, not proof of an intrusion. Analysts must investigate and validate alerts.

## 2. Architecture

```text
PCAP / approved lab traffic
          |
       Zeek
          |
    conn.log (JSON)
          |
   Zeek JSON parser
          |
   Flow feature extraction
          |
     +----+----------------+
     |                     |
Random Forest        Isolation Forest
(supervised)          (benign baseline)
     |                     |
     +---------+-----------+
               |
       Alert correlation
               |
       CSV report / UI
```

## 3. Folder structure

```text
project2-network-intrusion-ai/
├── README.md
├── pyproject.toml
├── requirements.txt
├── .gitignore
├── dashboard.py
├── data/
│   ├── demo_flows.csv             # generated synthetic training fixture
│   └── demo_zeek_conn.jsonl       # sample Zeek-style JSON connection records
├── models/                         # generated at runtime
├── output/                         # generated alert reports
├── scripts/
│   └── generate_demo_data.py       # recreate offline training fixture
├── src/netids/
│   ├── __init__.py
│   ├── cli.py                      # train / detect / convert commands
│   ├── cicids.py                   # CICIDS2017 CSV adapter
│   ├── detect.py                   # model inference and alert generation
│   ├── features.py                 # shared feature definitions and validation
│   ├── models.py                   # Random Forest + Isolation Forest training
│   └── zeek_parser.py              # conn.log JSONL parser
└── tests/
    └── test_zeek_parser.py
```

## 4. Tools and prerequisites

- Python **3.10 or newer** (Python 3.11 is recommended).
- `pip`, `venv`, and Git (recommended).
- [Zeek](https://docs.zeek.org/en/current/install.html) for PCAP-to-connection-log conversion.
- Wireshark/tcpdump for inspecting capture files (optional but recommended).
- Public CICIDS2017 dataset for a more realistic evaluation (optional).

The code is Python and does not require C/C++ compilation. The setup/build step is installing the Python project into a virtual environment.

## 5. Installation

Run from this project directory.

### Linux / macOS

```bash
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
```

### Windows PowerShell

```powershell
py -3 --version
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
```

## 6. Run the complete offline demo

The repository includes a synthetic feature dataset and sample Zeek-style JSON records. It does not require live traffic or an external dataset.

```bash
# 1. (Optional) Recreate the reproducible synthetic training data
python scripts/generate_demo_data.py

# 2. Train both models and save evaluation metrics
python -m netids.cli train

# 3. Analyze sample Zeek JSONL connection records
python -m netids.cli detect
```

Expected generated files:

```text
models/network_ids.joblib
models/metrics.json
output/alerts.csv
```

The training command reports accuracy, precision, recall, F1-score, confusion matrix, and the number of training/evaluation rows. Because the included data is synthetic, those figures only verify that the software pipeline runs; they do not indicate real-world IDS effectiveness.

### Run the dashboard

```bash
streamlit run dashboard.py
```

The dashboard reads `output/alerts.csv` and displays the flow records, model predictions, anomaly flags, and alert reasons.

## 7. Use Zeek to analyze a PCAP

The normal workflow is to analyze a packet capture with Zeek and write JSON logs. Zeek's `conn.log` includes connection-level information such as originator/responder addresses, ports, protocol, duration, bytes, and packet counts.

From a directory containing an authorized PCAP:

```bash
mkdir -p zeek-output
cd zeek-output
zeek -r /path/to/authorized-capture.pcap LogAscii::use_json=T
```

This creates `conn.log` as newline-delimited JSON. Return to the project directory and run:

```bash
python -m netids.cli detect \
  --input /path/to/zeek-output/conn.log \
  --model models/network_ids.joblib \
  --output output/pcap_alerts.csv
```

You can also inspect the data first:

```bash
head -n 3 /path/to/zeek-output/conn.log
```

Only capture traffic in an isolated lab or on networks you are authorized to monitor. Do not collect user traffic without permission and appropriate institutional approval.

## 8. Train with CICIDS2017

For a more credible college evaluation, use the Canadian Institute for Cybersecurity's [CICIDS2017 dataset](https://www.unb.ca/cic/datasets/ids-2017.html). The dataset provides labeled flow CSV files and PCAP captures. Download the CSV dataset from the official page and note the dataset's associated publication/license and citation requirements.

Convert a CICIDS2017 machine-learning CSV with the common column names:

```bash
python -m netids.cli convert-cicids \
  --input /path/to/MachineLearningCVE.csv \
  --output data/cicids_flows.csv
```

Then train:

```bash
python -m netids.cli train --input data/cicids_flows.csv --model-dir models/cicids
```

When `Source IP` and `Timestamp` are also present in the downloaded CSV, the adapter derives the rolling `src_conn_rate` feature. If those optional columns are absent, it sets that feature to zero; for the closest match between training and Zeek detection features, prefer PCAP-to-Zeek data or retain the source/time columns. The adapter uses the following fields:

| Project feature | CICIDS2017 source column |
|---|---|
| `duration` | `Flow Duration` (converted from microseconds to seconds) |
| `orig_pkts` | `Total Fwd Packets` |
| `resp_pkts` | `Total Backward Packets` |
| `orig_bytes` | `Total Length of Fwd Packets` |
| `resp_bytes` | `Total Length of Bwd Packets` |
| `resp_port` | `Destination Port` |
| `proto_num` | `Protocol` |
| `src_conn_rate` | Set to 0 because this column is not consistently present in the input CSV variants |
| `label` | `BENIGN` stays benign; every other label maps to `SUSPICIOUS` |

**Important dataset caveats:** CICIDS2017 has multiple CSV variants and header differences; confirm that your downloaded file uses the expected column names. The current adapter intentionally uses a compact subset of flow features, not all CICIDS fields. Because it collapses all non-BENIGN labels into SUSPICIOUS, it is a binary classifier, not an attack-family classifier. For robust evaluation, split by capture/day or another meaningful grouping to reduce train/test contamination. Do not randomly split near-duplicate flows and then claim the resulting score generalizes to unseen environments.

The Isolation Forest is trained on the BENIGN portion of the training CSV. If the input labels or benign samples are poor, its baseline will also be poor.

## 9. Feature engineering

The current feature vector is:

| Feature | Description |
|---|---|
| `duration` | Connection duration in seconds |
| `orig_bytes` | Bytes sent by the originator |
| `resp_bytes` | Bytes sent by the responder |
| `orig_pkts` | Originator packet count |
| `resp_pkts` | Responder packet count |
| `resp_port` | Responder/destination port |
| `proto_num` | IP protocol number (TCP=6, UDP=17, ICMP=1) |
| `src_conn_rate` | Connections from the same originator in the preceding 60-second window, including current record |

The parser expects Zeek JSON `conn.log` fields such as `ts`, `id.orig_h`, `id.resp_h`, `id.resp_p`, `proto`, `duration`, `orig_bytes`, `resp_bytes`, `orig_pkts`, and `resp_pkts`. It accepts missing numeric values and replaces them with zero; for a production sensor, improve missing-value handling and data quality checks rather than assuming zero is always correct.

## 10. Model design

### Supervised model — Random Forest

- Input: the eight numeric flow features.
- Labels: BENIGN and SUSPICIOUS.
- Class weighting: balanced to reduce majority-class dominance.
- Evaluation: held-out stratified split for the bundled demo.
- Output: predicted label and suspicious-class probability.

### Unsupervised baseline — Isolation Forest

- Trained only on rows labeled BENIGN.
- Learns a baseline for normal-flow feature distributions.
- Marks outliers as anomalies.
- Output: anomaly flag and decision score.

### Alert logic

A flow is flagged if either:

- Random Forest predicts SUSPICIOUS; or
- Isolation Forest marks it as anomalous.

This OR rule favors recall but can increase false positives. You should explain this trade-off in an interview and evaluate alternate thresholds or correlation logic. The `alert_reason` column shows which model contributed to the alert.

## 11. Tests

```bash
pytest -q
```

Tests verify Zeek JSON parsing, source connection-rate calculation, and benign/suspicious label normalization.

## 12. Suggested interview demonstration

1. Explain the distinction between packet capture, Zeek connection logs, and ML feature vectors.
2. Show the eight flow features and explain why each could be relevant.
3. Train the Random Forest and Isolation Forest models.
4. Explain the confusion matrix and why accuracy alone is insufficient.
5. Run detection on the bundled sample Zeek log.
6. Show an alert and its source IP, destination port, model prediction, anomaly flag, and reason.
7. Explain how you would investigate the alert using Wireshark and Zeek logs.
8. Discuss generalization, false positives, concept drift, capture bias, and why benchmark metrics do not prove production effectiveness.

## 13. Known limitations and future improvements

- Bundled training and sample connection data are synthetic.
- The current supervised task is binary; it does not distinguish attack families.
- Source connection rate is calculated from the records in the input file, not from a stateful streaming collector.
- The compact feature set does not include payload inspection, DNS context, TLS metadata, asset criticality, or user identity.
- Isolation Forest thresholding and OR alert logic may create false positives.
- CICIDS conversion maps all non-benign categories to SUSPICIOUS.
- A production deployment needs controlled capture, privacy safeguards, data retention policy, drift monitoring, analyst feedback, and extensive validation.

Possible extensions include P4-based telemetry, real-time flow ingestion, per-device baselines, explainable alerts, model calibration, and testing across different network environments.

## 14. References

- [Zeek documentation — JSON logs and conn.log](https://docs.zeek.org/en/current/tutorial/logs.html)
- [Zeek installation documentation](https://docs.zeek.org/en/current/install.html)
- [CICIDS2017 official dataset page](https://www.unb.ca/cic/datasets/ids-2017.html)
- [scikit-learn RandomForestClassifier](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html)
- [scikit-learn IsolationForest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)
