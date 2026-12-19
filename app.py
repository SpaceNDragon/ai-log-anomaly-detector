from pathlib import Path
import pandas as pd
import streamlit as st
from dotenv import load_dotenv

from src.log_parser import detect_and_parse_logs
from src.anomaly_detector import detect_log_anomalies
from src.ai_explainer import explain_anomalies_with_ai

load_dotenv()

st.set_page_config(page_title="Automated Log Anomaly Detector", layout="wide")
st.title("Automated Log Anomaly Detector (ML + AI)")
st.caption(
    "Unsupervised Isolation Forest anomaly detection for Linux SSH auth.log & Nginx access logs, with optional Gemini AI MITRE mapping and Sigma rule drafting"
)

sample_dir = Path("sample_logs")
sample_files = sorted(sample_dir.glob("*.log")) if sample_dir.exists() else []

with st.sidebar:
    st.header("Log Input & Model Settings")
    input_mode = st.radio("Choose log source:", ["Sample Log File", "Upload .log / .txt", "Paste Raw Logs"])
    log_type_choice = st.selectbox("Log Format:", ["Auto-Detect", "Linux Auth (SSH)", "Nginx Web Access"])
    contamination = st.slider(
        "Isolation Forest Sensitivity (Contamination):",
        min_value=0.05,
        max_value=0.35,
        value=0.15,
        step=0.05,
        help="Expected fraction of anomalous IPs in the log file.",
    )

    raw_logs = ""
    if input_mode == "Sample Log File" and sample_files:
        selected_sample = st.selectbox("Select sample log:", sample_files, format_func=lambda p: p.name)
        raw_logs = selected_sample.read_text(encoding="utf-8", errors="replace")
        with st.expander("Preview raw log lines"):
            st.code(raw_logs, language="text")
    elif input_mode == "Upload .log / .txt":
        uploaded = st.file_uploader("Upload log file", type=["log", "txt"])
        if uploaded:
            raw_logs = uploaded.read().decode("utf-8", errors="replace")
    else:
        default_text = sample_files[0].read_text(encoding="utf-8") if sample_files else ""
        raw_logs = st.text_area("Paste raw logs:", value=default_text, height=280)

if not raw_logs.strip():
    st.info("Select a sample log or upload a Linux auth.log / Nginx access.log file from the sidebar.")
    st.stop()

detected_type, events_df = detect_and_parse_logs(raw_logs, log_type_choice)

if events_df.empty:
    st.error("No valid Linux SSH auth or Nginx access log lines could be parsed. Check your log format.")
    st.stop()

scored_df = detect_log_anomalies(events_df, detected_type, contamination=contamination)
anomalies_df = scored_df[scored_df["is_anomaly"]]

# Top KPI Metrics
c1, c2, c3, c4 = st.columns(4)
c1.metric("Detected Log Type", "Linux SSH Auth" if detected_type == "linux_auth" else "Nginx Access")
c2.metric("Total Events Parsed", len(events_df))
c3.metric("Unique Source IPs", len(scored_df))
c4.metric("Anomalous IPs Flagged", len(anomalies_df))

# Charts & Table
st.subheader("Anomaly Score by Source IP (Isolation Forest)")
chart_df = scored_df.set_index("ip")[["anomaly_score"]]
st.bar_chart(chart_df)

st.subheader("Flagged Anomalous IPs")
if anomalies_df.empty:
    st.success("No anomalous IPs flagged at the current contamination threshold.")
else:
    st.dataframe(anomalies_df, use_container_width=True, hide_index=True)

with st.expander("View All Scored Source IPs (Baseline + Anomalies)"):
    st.dataframe(scored_df, use_container_width=True, hide_index=True)

# Raw log drill-down for any IP
st.subheader("Raw Log Evidence Drill-Down")
selected_ip = st.selectbox("Inspect raw log entries for IP:", scored_df["ip"].tolist())
ip_logs = events_df[events_df["ip"] == selected_ip]["raw"].tolist()
st.code("\n".join(ip_logs), language="text")

# Optional AI SOC Analysis + Sigma Rule Generator
st.divider()
st.subheader("AI Detection Engineer Analysis & Starter Sigma Rule")
if st.button("Generate AI SOC Summary & Sigma Rule", type="primary"):
    if anomalies_df.empty:
        st.warning("No anomalies flagged to analyse.")
    else:
        flagged_ips = anomalies_df["ip"].tolist()
        flagged_raw_lines = events_df[events_df["ip"].isin(flagged_ips)]["raw"].tolist()
        with st.spinner("Generating MITRE ATT&CK analysis and Sigma detection rule..."):
            try:
                ai_out = explain_anomalies_with_ai(
                    detected_type,
                    anomalies_df.to_dict(orient="records"),
                    flagged_raw_lines,
                )
            except Exception as exc:
                st.error(f"AI Analysis failed: {exc}")
                st.stop()

        st.info(ai_out.get("executive_summary", ""))

        left, right = st.columns(2)
        with left:
            st.markdown("### Attack Classifications & MITRE ATT&CK")
            for item in ai_out.get("attack_classifications", []):
                st.markdown(
                    f"- **`{item.get('ip')}`** — **{item.get('attack_type')}** "
                    f"(`{item.get('severity')}` | `{item.get('mitre_id')}` {item.get('mitre_name')}): "
                    f"{item.get('analyst_note')}"
                )

            st.markdown("### Containment Playbook")
            for idx, step in enumerate(ai_out.get("containment_steps", [])):
                st.checkbox(step, value=False, key=f"log_contain_{idx}")

        with right:
            st.markdown("### Starter Sigma Detection Rule (YAML)")
            sigma_yaml = ai_out.get("starter_sigma_rule", "")
            st.code(sigma_yaml, language="yaml")
            st.download_button(
                label="Download Sigma Rule (.yml)",
                data=sigma_yaml,
                file_name=f"sigma_{detected_type}_anomaly.yml",
                mime="text/yaml",
            )
