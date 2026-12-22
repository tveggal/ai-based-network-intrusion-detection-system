"""Streamlit dashboard for output/alerts.csv."""

from pathlib import Path

import pandas as pd
import streamlit as st

st.set_page_config(page_title="Network Intrusion AI", layout="wide")
st.title("ML-Based Network Intrusion Detection")
st.caption("Offline college-project prototype. Alerts are model outputs, not confirmed incidents.")

report_path = Path("output/alerts.csv")
if not report_path.exists():
    st.warning("No alerts report found. Run: python -m netids.cli detect")
    st.stop()

data = pd.read_csv(report_path)
if data.empty:
    st.info("No flow records found.")
    st.stop()

c1, c2, c3 = st.columns(3)
c1.metric("Flows analyzed", len(data))
c2.metric("Alerts", int(data["alert"].astype(str).str.lower().isin(["true", "1"]).sum()))
c3.metric("ML suspicious", int((data["ml_prediction"] == "SUSPICIOUS").sum()))

st.subheader("Model predictions")
st.bar_chart(data["ml_prediction"].value_counts())
st.subheader("Flow records")
columns = [c for c in ["timestamp", "src_ip", "dst_ip", "resp_port", "proto_num", "ml_prediction", "suspicious_probability", "is_anomaly", "alert", "alert_reason"] if c in data.columns]
st.dataframe(data[columns], use_container_width=True)
