"""SentinelFlow SOC Analyst Dashboard.

Interactive Streamlit application featuring:
1. Real-time Flow Replay Controller with variable streaming rate.
2. Live Intrusion & Zero-Day Alert Feed.
3. Anomaly Score Timeline with dynamic threshold indicator.
4. Attack Taxonomy & Distribution Breakdown.
5. Deep-dive Explainability Panel (SHAP attributions & Z-score deviations).
"""

from datetime import datetime
from pathlib import Path
import time
import joblib
import numpy as np
import pandas as pd
import requests
import streamlit as st

st.set_page_config(
    page_title="SentinelFlow — SOC Threat Analytics",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Styling and CSS
st.markdown("""
<style>
    .metric-card {
        background-color: #1e293b;
        border-radius: 8px;
        padding: 16px;
        border: 1px solid #334155;
    }
    .badge-critical { background-color: #ef4444; color: white; padding: 4px 8px; border-radius: 4px; font-weight: bold; }
    .badge-high { background-color: #f97316; color: white; padding: 4px 8px; border-radius: 4px; font-weight: bold; }
    .badge-unknown { background-color: #a855f7; color: white; padding: 4px 8px; border-radius: 4px; font-weight: bold; }
    .badge-benign { background-color: #10b981; color: white; padding: 4px 8px; border-radius: 4px; font-weight: bold; }
</style>
""", unsafe_allow_html=True)


@st.cache_resource
def load_bundle_cached():
    bundle_path = Path("models/sentinelflow_v1.joblib")
    if bundle_path.exists():
        return joblib.load(bundle_path)
    return None


@st.cache_data
def load_replay_sample():
    sample_path = Path("data/processed/replay_sample.parquet")
    if sample_path.exists():
        return pd.read_parquet(sample_path)
    return None


bundle = load_bundle_cached()
replay_df = load_replay_sample()

# Session State initialization
if "alerts_history" not in st.session_state:
    st.session_state.alerts_history = []
if "scores_timeline" not in st.session_state:
    st.session_state.scores_timeline = []
if "is_replaying" not in st.session_state:
    st.session_state.is_replaying = False

# Sidebar Controls
st.sidebar.image("https://img.icons8.com/fluency/96/shield.png", width=64)
st.sidebar.title("SentinelFlow")
st.sidebar.caption("ML-Powered Network Threat Analytics")

mode = st.sidebar.radio("Inference Backend Mode", ["Direct Engine (In-Memory)", "FastAPI Service (HTTP :8000)"])
api_url = st.sidebar.text_input("FastAPI Endpoint URL", "http://localhost:8000")

st.sidebar.markdown("---")
st.sidebar.subheader("Replay Simulation Controls")
replay_rate = st.sidebar.slider("Flows per second", min_value=1, max_value=25, value=5)
batch_size = st.sidebar.slider("Flows per batch", min_value=10, max_value=200, value=50)

col_b1, col_b2 = st.sidebar.columns(2)
start_replay = col_b1.button("▶️ Start Replay", use_container_width=True)
clear_data = col_b2.button("🗑️ Clear", use_container_width=True)

if clear_data:
    st.session_state.alerts_history = []
    st.session_state.scores_timeline = []
    st.rerun()

# Header Metrics
st.title("🛡️ SentinelFlow Threat Analytics Center")
st.markdown("Real-time network metadata monitoring, multi-class attack classification, and unsupervised zero-day anomaly detection.")

threshold_val = bundle['threshold'] if bundle else 0.85

m1, m2, m3, m4 = st.columns(4)
total_flows_scored = len(st.session_state.scores_timeline)
total_alerts = len(st.session_state.alerts_history)
critical_alerts = sum(1 for a in st.session_state.alerts_history if a.get('label') == 'known_attack')
unknown_anomalies = sum(1 for a in st.session_state.alerts_history if a.get('label') == 'suspicious_unknown')

m1.metric("Flows Monitored", f"{total_flows_scored:,}")
m2.metric("Total Security Alerts", f"{total_alerts:,}", delta=f"{total_alerts} triggered" if total_alerts else None)
m3.metric("Known Attack Signatures", f"{critical_alerts:,}")
m4.metric("Zero-Day Anomalies (Unknown)", f"{unknown_anomalies:,}")

# Replay Execution
if start_replay:
    if replay_df is None or len(replay_df) == 0:
        st.error("Replay dataset not found. Please run scripts/generate_cicids_flows.py first.")
    else:
        status_bar = st.progress(0, text="Streaming network flows...")
        sample_batch = replay_df.sample(n=min(batch_size, len(replay_df)), replace=False).reset_index(drop=True)

        for i, row in sample_batch.iterrows():
            flow_features = row.drop(labels=['flow_id', 'label', 'attack_group'], errors='ignore').to_dict()
            flow_features = {k: float(v) for k, v in flow_features.items()}

            scored_result = None
            if mode == "FastAPI Service (HTTP :8000)":
                try:
                    resp = requests.post(f"{api_url}/score", json={"features": flow_features}, timeout=1.0)
                    if resp.status_code == 200:
                        scored_result = resp.json()
                except Exception:
                    pass

            # Fallback to direct engine
            if scored_result is None and bundle is not None:
                from sentinelflow.models.decision import decide
                scored_result = decide(bundle, pd.DataFrame([flow_features]))

            if scored_result:
                scored_result['timestamp'] = datetime.now().strftime("%H:%M:%S.%f")[:-3]
                scored_result['true_label'] = row.get('attack_group', 'Unknown')
                st.session_state.scores_timeline.append({
                    'timestamp': scored_result['timestamp'],
                    'anomaly_score': scored_result['anomaly_score'],
                    'threshold': threshold_val,
                    'is_alert': scored_result['label'] != 'benign'
                })

                if scored_result['label'] != 'benign':
                    st.session_state.alerts_history.append(scored_result)

            status_bar.progress((i + 1) / len(sample_batch), text=f"Streaming flow {i+1}/{len(sample_batch)}...")
            time.sleep(1.0 / replay_rate)

        status_bar.empty()
        st.rerun()

# Layout: Two Columns (Charts & Timeline / Alert Feed & Explanations)
col_left, col_right = st.columns([3, 2])

with col_left:
    st.subheader("📈 Real-Time Anomaly Score Timeline")
    if st.session_state.scores_timeline:
        timeline_df = pd.DataFrame(st.session_state.scores_timeline[-60:])
        st.line_chart(
            timeline_df.set_index('timestamp')[['anomaly_score', 'threshold']],
            height=280
        )
    else:
        st.info("Start flow replay in the sidebar to visualize real-time anomaly scores.")

    st.subheader("📊 Detected Threats Breakdown")
    if st.session_state.alerts_history:
        alert_classes = [a.get('class') or 'Zero-Day (Suspicious Unknown)' for a in st.session_state.alerts_history]
        class_series = pd.Series(alert_classes).value_counts()
        st.bar_chart(class_series, height=220)
    else:
        st.caption("No alerts logged yet.")

with col_right:
    st.subheader("🚨 Live Security Alert Feed")
    if st.session_state.alerts_history:
        for alert in reversed(st.session_state.alerts_history[-10:]):
            label_type = alert['label']
            badge_class = "badge-critical" if label_type == 'known_attack' else "badge-unknown"
            header_title = f"{alert.get('class') or 'Novel Zero-Day Threat'}"

            with st.expander(f"[{alert['timestamp']}] {header_title} (Anomaly: {alert['anomaly_score']:.3f})", expanded=True):
                st.markdown(f"**Classification**: `{alert['label']}` | **Confidence**: `{alert['confidence']*100:.1f}%`")
                st.markdown(f"**Threat Reason & Attributions**:\n> `{alert['reason']}`")
                if 'true_label' in alert:
                    st.caption(f"Ground Truth Origin: `{alert['true_label']}`")
    else:
        st.info("No security alerts generated. Network traffic baseline normal.")
