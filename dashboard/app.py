"""SentinelFlow SOC Analyst Dashboard.

Modern Fintech-Inspired Bento UI with Deep Indigo-Violet Hero, Crisp Light Cards,
and Glassmorphic AI Threat Brief:
1. Live Incremental Flow Replay Controller with Start/Stop and variable streaming rate.
2. Live API Health, Latency Monitoring, and /alerts Synchronization.
3. Altair Indigo Vertical Pulse Timeline & Threat Allocation Breakdown.
4. Filterable Live Alert Feed with Severity Pills, Triage Controls, and Threat Intelligence.
5. Manual Flow Inspector ("What-If" analysis) & SQL/Chart Threat Intelligence Hub.
"""

from datetime import datetime
from pathlib import Path
import sqlite3
import time
from typing import Any, Dict, Optional

import altair as alt
import joblib
import pandas as pd
import requests
import streamlit as st

from sentinelflow.explain.threats import (
    THREAT_PROFILES,
    build_session_threat_report,
    get_threat_profile,
)
from sentinelflow.models.decision import decide

st.set_page_config(
    page_title="SentinelFlow — AI Threat Pulse",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --- GLOBAL FINTECH-INSPIRED INDIGO & BENTO CSS ---
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Playfair+Display:ital,wght@0,600;1,500;1,600&display=swap');

    /* App canvas */
    .stApp {
        background-color: #f4f5fb;
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
        color: #0f172a;
    }
    .block-container {
        padding-top: 1.2rem !important;
        padding-bottom: 2rem !important;
        max-width: 1380px;
    }

    /* Sidebar polish */
    section[data-testid="stSidebar"] {
        background-color: #ffffff;
        border-right: 1px solid #e6e8f2;
    }
    section[data-testid="stSidebar"] .stButton > button {
        border-radius: 999px !important;
        font-weight: 600 !important;
        border: 1px solid #e2e4f0 !important;
        background-color: #ffffff !important;
        color: #0f172a !important;
        transition: all 0.15s ease;
    }
    section[data-testid="stSidebar"] .stButton > button:hover {
        border-color: #4f46e5 !important;
        color: #4f46e5 !important;
        background-color: #f5f6ff !important;
    }

    /* Hero gradient header */
    .sf-hero {
        background: radial-gradient(circle at 75% 20%, rgba(124, 131, 255, 0.55) 0%, rgba(79, 70, 229, 0.0) 50%),
                    linear-gradient(135deg, #090b28 0%, #191c63 45%, #4746e5 85%, #7279ff 100%);
        border-radius: 26px;
        padding: 28px 32px;
        color: #ffffff;
        margin-bottom: 20px;
        box-shadow: 0 20px 45px rgba(25, 28, 99, 0.18);
        display: grid;
        grid-template-columns: 1.35fr 1fr;
        gap: 24px;
        align-items: center;
    }
    .sf-eyebrow {
        font-size: 0.82rem;
        color: rgba(226, 232, 255, 0.78);
        margin-bottom: 8px;
        letter-spacing: 0.01em;
    }
    .sf-greeting {
        font-size: 2.35rem;
        font-weight: 700;
        line-height: 1.12;
        color: #ffffff;
        margin: 0 0 18px 0;
        letter-spacing: -0.02em;
    }
    .sf-greeting em {
        font-family: 'Playfair Display', Georgia, serif;
        font-style: italic;
        font-weight: 500;
        color: #e0e7ff;
    }
    .sf-pill-row {
        display: flex;
        flex-wrap: wrap;
        gap: 10px;
        margin-bottom: 14px;
    }
    .sf-hero-pill {
        background: #ffffff;
        color: #0f172a;
        padding: 8px 16px;
        border-radius: 999px;
        font-size: 0.82rem;
        font-weight: 600;
        box-shadow: 0 4px 12px rgba(10, 12, 40, 0.12);
    }
    .sf-hero-pill-dark {
        background: rgba(255, 255, 255, 0.14);
        color: #eef2ff;
        border: 1px solid rgba(255, 255, 255, 0.22);
        padding: 8px 16px;
        border-radius: 999px;
        font-size: 0.82rem;
        font-weight: 500;
        backdrop-filter: blur(10px);
    }
    .sf-search-bar {
        background: rgba(255, 255, 255, 0.13);
        border: 1px solid rgba(255, 255, 255, 0.22);
        border-radius: 999px;
        padding: 10px 18px;
        font-size: 0.84rem;
        color: rgba(241, 245, 255, 0.88);
        display: flex;
        justify-content: space-between;
        align-items: center;
        max-width: 440px;
        backdrop-filter: blur(12px);
    }

    /* Glassmorphic AI Brief Card */
    .sf-ai-card {
        background: linear-gradient(155deg, rgba(13, 15, 42, 0.92) 0%, rgba(28, 30, 74, 0.88) 100%);
        border: 1px solid rgba(255, 255, 255, 0.15);
        border-radius: 22px;
        padding: 20px 22px;
        box-shadow: 0 18px 40px rgba(8, 10, 32, 0.35);
        backdrop-filter: blur(18px);
    }
    .sf-ai-top {
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 14px;
        font-size: 0.78rem;
        color: #cbd5e1;
    }
    .sf-ai-status {
        background: rgba(255, 255, 255, 0.08);
        padding: 4px 10px;
        border-radius: 999px;
        font-size: 0.72rem;
        color: #c7d2fe;
    }
    .sf-ai-icon {
        width: 38px;
        height: 38px;
        border-radius: 12px;
        background: linear-gradient(135deg, #4f46e5, #8b5cf6);
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 1.15rem;
        color: #ffffff;
        margin-bottom: 12px;
        box-shadow: 0 6px 18px rgba(99, 102, 241, 0.45);
    }
    .sf-ai-title {
        font-size: 1.32rem;
        font-weight: 600;
        color: #ffffff;
        margin-bottom: 6px;
    }
    .sf-ai-title em {
        font-family: 'Playfair Display', Georgia, serif;
        font-style: italic;
        font-weight: 500;
        color: #c7d2fe;
    }
    .sf-ai-desc {
        font-size: 0.8rem;
        color: #94a3b8;
        line-height: 1.45;
        margin-bottom: 12px;
    }
    .sf-ai-tags {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        margin-bottom: 14px;
    }
    .sf-ai-tag {
        background: rgba(255, 255, 255, 0.07);
        border: 1px solid rgba(255, 255, 255, 0.12);
        border-radius: 999px;
        padding: 4px 10px;
        font-size: 0.72rem;
        color: #e2e8f0;
    }
    .sf-ai-cta {
        background: #ffffff;
        color: #0f172a;
        border-radius: 999px;
        padding: 9px 14px;
        text-align: center;
        font-size: 0.82rem;
        font-weight: 600;
    }

    /* White Bento Cards */
    .bento-card {
        background: #ffffff;
        border: 1px solid #e6e8f2;
        border-radius: 22px;
        padding: 18px 20px;
        box-shadow: 0 8px 24px rgba(15, 23, 42, 0.04);
        margin-bottom: 14px;
    }
    .bento-head {
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 8px;
    }
    .bento-title {
        font-size: 0.88rem;
        font-weight: 600;
        color: #475569;
    }
    .bento-icon-circle {
        width: 30px;
        height: 30px;
        border-radius: 999px;
        background: #f1f3fa;
        color: #4f46e5;
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 0.88rem;
        font-weight: 700;
    }
    .bento-value {
        font-size: 1.95rem;
        font-weight: 700;
        color: #0f172a;
        letter-spacing: -0.02em;
        line-height: 1.15;
        margin: 4px 0 8px 0;
    }
    .bento-value span.muted {
        color: #94a3b8;
        font-weight: 500;
    }
    .pill-safe {
        display: inline-block;
        background: #e6f9f1;
        color: #059669;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 0.74rem;
        font-weight: 600;
    }
    .pill-warn {
        display: inline-block;
        background: #fdecec;
        color: #dc2626;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 0.74rem;
        font-weight: 600;
    }
    .pill-indigo {
        display: inline-block;
        background: #eef2ff;
        color: #4f46e5;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 0.74rem;
        font-weight: 600;
    }

    /* Severity & Triage Badges */
    .badge {
        display: inline-block;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.03em;
        margin-right: 6px;
    }
    .badge-critical { background-color: #fdecec; color: #dc2626; border: 1px solid #fecaca; }
    .badge-high { background-color: #fff3e6; color: #ea580c; border: 1px solid #fed7aa; }
    .badge-medium { background-color: #fef9c3; color: #b45309; border: 1px solid #fde68a; }
    .badge-unknown { background-color: #f3e8ff; color: #7e22ce; border: 1px solid #e9d5ff; }
    .badge-benign { background-color: #e6f9f1; color: #059669; border: 1px solid #a7f3d0; }
    .badge-triage { background-color: #f1f5f9; color: #475569; border: 1px solid #e2e8f0; }

    .threat-box {
        background-color: #f8f9fd;
        border-left: 3px solid #4f46e5;
        padding: 10px 14px;
        border-radius: 8px;
        margin-top: 8px;
        font-size: 0.86rem;
        color: #334155;
    }

    /* Tabs styling */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
        background: #ffffff;
        padding: 6px 10px;
        border-radius: 999px;
        border: 1px solid #e6e8f2;
        box-shadow: 0 4px 12px rgba(15, 23, 42, 0.03);
        width: fit-content;
        margin-bottom: 14px;
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 999px !important;
        padding: 6px 16px !important;
        font-weight: 600 !important;
        color: #475569 !important;
    }
    .stTabs [aria-selected="true"] {
        background-color: #0f172a !important;
        color: #ffffff !important;
    }
    .stTabs [data-baseweb="tab-highlight"] {
        display: none;
    }

    /* Expander cards */
    div[data-testid="stExpander"] {
        background: #ffffff;
        border: 1px solid #e6e8f2 !important;
        border-radius: 16px !important;
        box-shadow: 0 4px 14px rgba(15, 23, 42, 0.03);
    }

    @media (max-width: 960px) {
        .sf-hero { grid-template-columns: 1fr; }
    }
</style>
""", unsafe_allow_html=True)

SEVERITY_BADGE_CLASS = {
    "Critical": "badge-critical",
    "High": "badge-high",
    "Medium": "badge-medium",
    "Unknown / High": "badge-unknown",
    "Low": "badge-benign",
}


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


def check_api_health(url: str) -> Optional[Dict[str, Any]]:
    try:
        resp = requests.get(f"{url.rstrip('/')}/health", timeout=1.2)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        return None
    return None


def score_flow(
    flow_features: Dict[str, float],
    mode: str,
    api_url: str,
    bundle: Optional[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Score a single flow via FastAPI or direct in-memory bundle, returning result + latency_ms."""
    t0 = time.perf_counter()
    if mode == "FastAPI Service (HTTP :8000)":
        try:
            resp = requests.post(
                f"{api_url.rstrip('/')}/score",
                json={"features": flow_features},
                timeout=2.0,
            )
            if resp.status_code == 200:
                res = resp.json()
                res["latency_ms"] = (time.perf_counter() - t0) * 1000.0
                return res
            st.session_state.api_error = f"API returned HTTP {resp.status_code}: {resp.text[:120]}"
        except Exception as exc:
            st.session_state.api_error = f"FastAPI unreachable ({exc}); using in-memory fallback."

    if bundle is not None:
        res = decide(bundle, pd.DataFrame([flow_features]))
        res["latency_ms"] = (time.perf_counter() - t0) * 1000.0
        return res
    return None


bundle = load_bundle_cached()
replay_df = load_replay_sample()

# Session State Initialization
defaults = {
    "alerts_history": [],
    "scores_timeline": [],
    "latencies_ms": [],
    "is_replaying": False,
    "flow_seq": 0,
    "api_error": None,
}
for k, v in defaults.items():
    if k not in st.session_state:
        st.session_state[k] = v

# --- SIDEBAR CONTROLS ---
st.sidebar.markdown(
    """
    <div style="display:flex;align-items:center;gap:10px;padding:6px 0 8px 0;">
        <div style="width:36px;height:36px;border-radius:11px;background:linear-gradient(135deg,#4f46e5,#7c3aed);display:flex;align-items:center;justify-content:center;color:#fff;font-size:1.1rem;box-shadow:0 4px 12px rgba(79,70,229,0.3);">🛡️</div>
        <div>
            <div style="font-size:1.15rem;font-weight:700;color:#0f172a;line-height:1.1;">SentinelFlow</div>
            <div style="font-size:0.75rem;color:#64748b;">AI Threat Pulse · v1.0.0</div>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)
st.sidebar.markdown("---")

mode = st.sidebar.radio(
    "Inference Backend",
    ["Direct Engine (In-Memory)", "FastAPI Service (HTTP :8000)"],
)
api_url = st.sidebar.text_input("FastAPI Endpoint URL", "http://127.0.0.1:8000")

api_status_label = "In-Memory Engine"
if mode == "FastAPI Service (HTTP :8000)":
    health_data = check_api_health(api_url)
    if health_data and health_data.get("status") == "ok":
        api_status_label = f"FastAPI v{health_data.get('model_version', '1.0.0')} Online"
        st.sidebar.success(
            f"API Online · v{health_data.get('model_version', '?')} · "
            f"{health_data.get('features_expected', '?')} features"
        )
        if st.sidebar.button("🔄 Sync Alerts from /alerts", use_container_width=True):
            try:
                r = requests.get(f"{api_url.rstrip('/')}/alerts?limit=200", timeout=2.0)
                if r.status_code == 200:
                    existing_reasons = {(a.get("reason"), a.get("anomaly_score")) for a in st.session_state.alerts_history}
                    added = 0
                    for item in r.json():
                        sig = (item.get("reason"), item.get("anomaly_score"))
                        if sig not in existing_reasons:
                            item.setdefault("timestamp", datetime.now().strftime("%H:%M:%S"))
                            item.setdefault("triaged", "Pending")
                            st.session_state.alerts_history.append(item)
                            added += 1
                    st.sidebar.info(f"Synced {added} new alerts from API.")
            except Exception as exc:
                st.sidebar.error(f"Sync failed: {exc}")
    else:
        api_status_label = "Fallback Mode"
        st.sidebar.warning("API Offline — replay will fall back to local bundle.")

st.sidebar.markdown("---")
st.sidebar.subheader("Replay Simulation Controls")
replay_rate = st.sidebar.slider("Flows per second", min_value=1, max_value=25, value=8)
batch_size = st.sidebar.slider("Flows per batch", min_value=10, max_value=200, value=40)

col_b1, col_b2, col_b3 = st.sidebar.columns(3)
if col_b1.button("▶️ Start", use_container_width=True):
    st.session_state.is_replaying = True
    st.session_state.api_error = None
if col_b2.button("⏹️ Stop", use_container_width=True):
    st.session_state.is_replaying = False
if col_b3.button("🗑️ Clear", use_container_width=True):
    st.session_state.alerts_history = []
    st.session_state.scores_timeline = []
    st.session_state.latencies_ms = []
    st.session_state.flow_seq = 0
    st.session_state.is_replaying = False
    st.session_state.api_error = None
    st.rerun()

threshold_val = float(bundle["threshold"]) if bundle else 0.9623

# --- HERO BANNER (DYNAMIC LIVE PULSE) ---
hero_placeholder = st.empty()


def render_hero():
    alerts = st.session_state.alerts_history
    timeline = st.session_state.scores_timeline
    known_c = sum(1 for a in alerts if a.get("label") == "known_attack")
    unk_c = sum(1 for a in alerts if a.get("label") == "suspicious_unknown")
    today_str = datetime.now().strftime("%A, %d %B · here's your network pulse")
    status_pill = "Streaming Live" if st.session_state.is_replaying else f"Ready · {api_status_label}"

    hero_placeholder.markdown(
        f"""
        <div class="sf-hero">
            <div>
                <div class="sf-eyebrow">{today_str}</div>
                <div class="sf-greeting">Threat pulse, <em>SentinelFlow.</em></div>
                <div class="sf-pill-row">
                    <span class="sf-hero-pill">+ {len(timeline):,} Flows Analyzed</span>
                    <span class="sf-hero-pill-dark">↗ Threshold {threshold_val:.3f} (p99)</span>
                </div>
                <div class="sf-search-bar">
                    <span>✦ Explainable ML: LightGBM + IsoForest + LOF + Z-Score</span>
                    <span style="opacity:0.7;">55 features</span>
                </div>
            </div>
            <div class="sf-ai-card">
                <div class="sf-ai-top">
                    <span>✦ AI Threat Brief</span>
                    <span class="sf-ai-status">● {status_pill}</span>
                </div>
                <div class="sf-ai-icon">✦</div>
                <div class="sf-ai-title">Let AI explain <em>your traffic</em></div>
                <div class="sf-ai-desc">
                    SentinelFlow inspects every flow to classify known intrusions, catch unseen zero-day anomalies, and attach SHAP explanations — in milliseconds.
                </div>
                <div class="sf-ai-tags">
                    <span class="sf-ai-tag">{known_c} Known Attacks</span>
                    <span class="sf-ai-tag">{unk_c} Zero-Day Outliers</span>
                    <span class="sf-ai-tag">SHAP Reasons</span>
                </div>
                <div class="sf-ai-cta">✦ {len(alerts)} Active Alerts · Use Sidebar Controls to Replay</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


render_hero()

if st.session_state.api_error:
    st.warning(st.session_state.api_error)

tab_monitor, tab_inspector, tab_intel = st.tabs([
    "🚨 Live Threat Monitor",
    "🔍 Manual Flow Inspector",
    "📊 Threat Intelligence & SQL Analytics",
])


def render_monitor_dashboard(
    bento_top_box,
    feed_box,
    breakdown_box,
    filter_label: str,
    filter_classes: list,
    min_anom: float,
    interactive_triage: bool = True,
):
    """Render Fintech-style Bento KPIs, Altair Indigo Pulse Chart, and Alert Cards."""
    alerts = st.session_state.alerts_history
    timeline = st.session_state.scores_timeline
    latencies = st.session_state.latencies_ms

    total_n = len(timeline)
    alerts_n = len(alerts)
    known_n = sum(1 for a in alerts if a.get("label") == "known_attack")
    unknown_n = sum(1 for a in alerts if a.get("label") == "suspicious_unknown")
    benign_n = max(total_n - alerts_n, 0)
    safe_pct = (benign_n / total_n * 100.0) if total_n > 0 else 100.0
    avg_lat = (sum(latencies[-50:]) / len(latencies[-50:])) if latencies else 0.0
    latest_anom = timeline[-1]["anomaly_score"] if timeline else 0.0

    # SVG Donut ring for Safe Traffic Rate (matches Growth Rate card in reference image)
    ring_dash = round(safe_pct * 1.63, 1)  # circumference ~163.4 for r=26

    # --- ROW 1: ASYMMETRIC BENTO GRID (PULSE CHART LEFT + 2x2 KPI CARDS RIGHT) ---
    with bento_top_box.container():
        c_chart, c_kpis = st.columns([1.25, 1.0], gap="medium")

        with c_chart:
            anom_int = f"{latest_anom:.2f}"
            st.markdown(
                f"""
                <div class="bento-card" style="margin-bottom:8px;">
                    <div class="bento-head">
                        <span class="bento-title">Anomaly score overview</span>
                        <span style="font-size:0.76rem;color:#64748b;">
                            <span style="color:#cbd5e1;">●</span> Normal &nbsp;
                            <span style="color:#4f46e5;">●</span> Flagged &nbsp;
                            <span style="color:#f59e0b;">┈</span> p99 ({threshold_val:.3f})
                        </span>
                    </div>
                    <div class="bento-value">{total_n:,}<span class="muted"> flows</span>
                        <span class="pill-indigo" style="vertical-align:middle;margin-left:8px;">Latest {anom_int}</span>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if timeline:
                t_df = pd.DataFrame(timeline[-60:])
                if "flow_seq" not in t_df.columns:
                    t_df["flow_seq"] = range(1, len(t_df) + 1)
                if "decision_type" not in t_df.columns:
                    t_df["decision_type"] = t_df.get("is_alert", pd.Series(False, index=t_df.index)).map(
                        lambda x: "known_attack" if x else "benign"
                    )
                if "predicted_label" not in t_df.columns:
                    t_df["predicted_label"] = t_df["decision_type"]

                bars = (
                    alt.Chart(t_df)
                    .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4, size=7)
                    .encode(
                        x=alt.X("flow_seq:O", title="Flow Sequence", axis=alt.Axis(labels=False, ticks=False)),
                        y=alt.Y("anomaly_score:Q", title=None, scale=alt.Scale(domain=[0, 1.05])),
                        color=alt.Color(
                            "decision_type:N",
                            scale=alt.Scale(
                                domain=["benign", "known_attack", "suspicious_unknown"],
                                range=["#d5d9ea", "#4f46e5", "#9333ea"],
                            ),
                            legend=None,
                        ),
                        tooltip=["flow_seq", "timestamp", "predicted_label", "anomaly_score"],
                    )
                )
                rule = alt.Chart(pd.DataFrame({"y": [threshold_val]})).mark_rule(
                    color="#f59e0b", strokeDash=[5, 4], strokeWidth=1.8
                ).encode(y="y:Q")
                st.altair_chart(
                    (bars + rule)
                    .properties(height=230)
                    .configure_view(strokeWidth=0)
                    .configure_axis(gridColor="#f1f3fa", labelColor="#64748b"),
                    use_container_width=True,
                )
            else:
                st.info("Click **▶️ Start** in the sidebar to stream simulated network flows.")

        with c_kpis:
            k1, k2 = st.columns(2, gap="small")
            k3, k4 = st.columns(2, gap="small")

            k1.markdown(
                f"""
                <div class="bento-card">
                    <div class="bento-head">
                        <span class="bento-title">Known attacks</span>
                        <span class="bento-icon-circle">⚡</span>
                    </div>
                    <div class="bento-value">{known_n:,}<span class="muted"> alerts</span></div>
                    <span class="{'pill-warn' if known_n > 0 else 'pill-safe'}">
                        {'↗ Active Signatures' if known_n > 0 else '✓ 0 Detected'}
                    </span>
                </div>
                """,
                unsafe_allow_html=True,
            )

            k2.markdown(
                f"""
                <div class="bento-card">
                    <div class="bento-head">
                        <span class="bento-title">Zero-day outliers</span>
                        <span class="bento-icon-circle">◎</span>
                    </div>
                    <div class="bento-value">{unknown_n:,}<span class="muted"> novel</span></div>
                    <span class="{'pill-indigo' if unknown_n > 0 else 'pill-safe'}">
                        {'✦ Unsupervised Flag' if unknown_n > 0 else '✓ Nominal Baseline'}
                    </span>
                </div>
                """,
                unsafe_allow_html=True,
            )

            k3.markdown(
                f"""
                <div class="bento-card">
                    <div class="bento-head">
                        <span class="bento-title">Scoring latency</span>
                        <span class="bento-icon-circle">⏱</span>
                    </div>
                    <div class="bento-value">{avg_lat:.1f}<span class="muted"> ms</span></div>
                    <span class="pill-safe">↗ Target &lt; 100 ms</span>
                </div>
                """,
                unsafe_allow_html=True,
            )

            k4.markdown(
                f"""
                <div class="bento-card">
                    <div class="bento-head">
                        <span class="bento-title">Safe traffic rate</span>
                        <span class="bento-icon-circle">🛡️</span>
                    </div>
                    <div style="display:flex;justify-content:space-between;align-items:center;">
                        <div>
                            <div class="bento-value" style="margin-bottom:4px;">{safe_pct:.0f}<span class="muted">%</span></div>
                            <span class="pill-safe">{benign_n:,} benign</span>
                        </div>
                        <svg width="64" height="64" viewBox="0 0 64 64">
                            <circle cx="32" cy="32" r="26" fill="none" stroke="#e6e8f2" stroke-width="7"/>
                            <circle cx="32" cy="32" r="26" fill="none" stroke="#4f46e5" stroke-width="7"
                                stroke-dasharray="{ring_dash} 164" stroke-linecap="round"
                                transform="rotate(-90 32 32)"/>
                        </svg>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # --- ROW 2 LEFT: RECENT ALERTS FEED ---
    with feed_box.container():
        st.markdown(
            f"""
            <div class="bento-card" style="padding:14px 18px;margin-bottom:10px;">
                <div class="bento-head" style="margin-bottom:0;">
                    <span class="bento-title" style="font-size:1.02rem;color:#0f172a;">Recent security alerts</span>
                    <span class="pill-indigo">{alerts_n} total flagged</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        filtered = [
            (idx, a)
            for idx, a in enumerate(alerts)
            if (filter_label == "All" or a.get("label") == filter_label)
            and ((a.get("class") or "Zero-Day") in filter_classes)
            and a.get("anomaly_score", 0.0) >= min_anom
        ]
        if not filtered:
            st.info("No alerts match the current filters. Start a replay to inspect live traffic.")
        else:
            for idx, alert in reversed(filtered[-10:]):
                prof = get_threat_profile(alert)
                sev = prof["severity"]
                badge_cls = SEVERITY_BADGE_CLASS.get(sev, "badge-unknown")
                title_cls = alert.get("class") or "Zero-Day Anomaly"
                triage_state = alert.get("triaged", "Pending")

                with st.expander(
                    f"[{alert['timestamp']}] {title_cls} · {sev} · Anomaly {alert['anomaly_score']:.3f} ({triage_state})",
                    expanded=(idx == filtered[-1][0]),
                ):
                    st.markdown(
                        f'<span class="badge {badge_cls}">{sev.upper()}</span>'
                        f'<span class="badge badge-triage">{alert["label"]}</span>'
                        f'<span class="badge badge-triage">{triage_state}</span>',
                        unsafe_allow_html=True,
                    )
                    st.markdown(
                        f"**Confidence:** `{alert['confidence']*100:.1f}%` &nbsp;|&nbsp; "
                        f"**Anomaly Score:** `{alert['anomaly_score']:.3f}` &nbsp;|&nbsp; "
                        f"**MITRE:** `{prof['mitre_tactic']}`"
                    )
                    st.markdown(f"**SHAP / Z-Score Reason:** `{alert['reason']}`")
                    st.markdown(
                        f'<div class="threat-box"><b>Threat Context:</b> {prof["summary"]}<br/>'
                        f'<b>Next Action:</b> {prof["mitigation"][0]}</div>',
                        unsafe_allow_html=True,
                    )
                    if "true_label" in alert:
                        st.caption(f"Ground Truth (Replay Corpus): `{alert['true_label']}`")

                    if interactive_triage:
                        tc1, tc2 = st.columns(2)
                        if tc1.button("✅ Acknowledge", key=f"ack_{idx}", use_container_width=True):
                            st.session_state.alerts_history[idx]["triaged"] = "Acknowledged"
                            st.rerun()
                        if tc2.button("🚫 False Positive", key=f"fp_{idx}", use_container_width=True):
                            st.session_state.alerts_history[idx]["triaged"] = "False Positive"
                            st.rerun()

    # --- ROW 2 RIGHT: THREAT ALLOCATION BREAKDOWN ---
    with breakdown_box.container():
        st.markdown(
            f"""
            <div class="bento-card" style="padding:14px 18px;margin-bottom:10px;">
                <div class="bento-head" style="margin-bottom:0;">
                    <span class="bento-title" style="font-size:1.02rem;color:#0f172a;">Threat allocation</span>
                    <span class="pill-safe">8 Taxonomies</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if alerts:
            rows = []
            for a in alerts:
                cls_name = a.get("class") or "Zero-Day"
                prof = get_threat_profile(a)
                rows.append({"Threat": cls_name, "Severity": prof["severity"]})
            bdf = pd.DataFrame(rows).groupby(["Threat", "Severity"], as_index=False).size()
            bar = (
                alt.Chart(bdf)
                .mark_bar(cornerRadiusTopLeft=5, cornerRadiusTopRight=5)
                .encode(
                    x=alt.X("Threat:N", sort="-y", title=None),
                    y=alt.Y("size:Q", title="Alerts"),
                    color=alt.Color(
                        "Severity:N",
                        scale=alt.Scale(
                            domain=["Critical", "High", "Medium", "Unknown / High"],
                            range=["#4f46e5", "#7c3aed", "#0ea5e9", "#ec4899"],
                        ),
                    ),
                    tooltip=["Threat", "Severity", "size"],
                )
                .properties(height=250)
                .configure_view(strokeWidth=0)
                .configure_axis(gridColor="#f1f3fa", labelColor="#475569")
            )
            st.altair_chart(bar, use_container_width=True)
        else:
            st.caption("Threat distribution will appear once alerts are triggered.")


# --- TAB 1: LIVE THREAT MONITOR ---
with tab_monitor:
    bento_top_placeholder = st.empty()

    # Filter & Export Bar
    with st.expander("🔎 Alert Filters & Session Threat Report Export", expanded=False):
        fc1, fc2, fc3 = st.columns(3)
        f_label = fc1.selectbox("Decision Type", ["All", "known_attack", "suspicious_unknown"])
        all_cls = ["DDoS", "DoS", "PortScan", "BruteForce", "WebAttack", "Botnet", "Other", "Zero-Day"]
        f_classes = fc2.multiselect("Attack Classes", all_cls, default=all_cls)
        f_min_anom = fc3.slider("Min Anomaly Score", 0.0, 1.0, 0.0, 0.05)

        if st.session_state.alerts_history:
            ex1, ex2 = st.columns(2)
            alerts_df = pd.DataFrame(st.session_state.alerts_history)
            ex1.download_button(
                "⬇️ Download Alerts CSV",
                data=alerts_df.to_csv(index=False).encode("utf-8"),
                file_name="sentinelflow_alerts.csv",
                mime="text/csv",
                use_container_width=True,
            )
            md_report = build_session_threat_report(
                st.session_state.alerts_history,
                len(st.session_state.scores_timeline),
                threshold_val,
            )
            ex2.download_button(
                "📄 Download Threat Report (.md)",
                data=md_report.encode("utf-8"),
                file_name="sentinelflow_threat_report.md",
                mime="text/markdown",
                use_container_width=True,
            )

    col_feed, col_alloc = st.columns([1.35, 1.0], gap="medium")
    with col_feed:
        feed_placeholder = st.empty()
    with col_alloc:
        breakdown_placeholder = st.empty()

    render_monitor_dashboard(
        bento_top_placeholder,
        feed_placeholder,
        breakdown_placeholder,
        f_label,
        f_classes,
        f_min_anom,
        interactive_triage=not st.session_state.is_replaying,
    )

    # Live incremental replay loop
    if st.session_state.is_replaying:
        if replay_df is None or len(replay_df) == 0:
            st.error("Replay dataset not found. Run `python scripts/generate_cicids_flows.py` first.")
            st.session_state.is_replaying = False
        else:
            status_bar = st.progress(0.0, text="Streaming network flows...")
            sample_batch = replay_df.sample(n=min(batch_size, len(replay_df)), replace=False).reset_index(drop=True)

            for i, row in sample_batch.iterrows():
                if not st.session_state.is_replaying:
                    break

                flow_features = row.drop(labels=["flow_id", "label", "attack_group"], errors="ignore").to_dict()
                flow_features = {k: float(v) for k, v in flow_features.items()}
                scored_result = score_flow(flow_features, mode, api_url, bundle)

                if scored_result:
                    st.session_state.flow_seq += 1
                    ts = datetime.now().strftime("%H:%M:%S")
                    scored_result["timestamp"] = ts
                    scored_result["true_label"] = row.get("attack_group", "Unknown")
                    scored_result["triaged"] = "Pending"

                    st.session_state.latencies_ms.append(scored_result.get("latency_ms", 0.0))
                    st.session_state.scores_timeline.append({
                        "flow_seq": st.session_state.flow_seq,
                        "timestamp": ts,
                        "anomaly_score": scored_result["anomaly_score"],
                        "decision_type": scored_result["label"],
                        "predicted_label": scored_result.get("class") or scored_result["label"],
                    })
                    if scored_result["label"] != "benign":
                        st.session_state.alerts_history.append(scored_result)

                render_hero()
                render_monitor_dashboard(
                    bento_top_placeholder,
                    feed_placeholder,
                    breakdown_placeholder,
                    f_label,
                    f_classes,
                    f_min_anom,
                    interactive_triage=False,
                )
                status_bar.progress((i + 1) / len(sample_batch), text=f"Scored flow {i + 1}/{len(sample_batch)}...")
                time.sleep(1.0 / replay_rate)

            status_bar.empty()
            st.session_state.is_replaying = False
            st.rerun()


# --- TAB 2: MANUAL FLOW INSPECTOR ---
with tab_inspector:
    st.markdown(
        """
        <div class="bento-card">
            <div class="bento-title" style="font-size:1.05rem;color:#0f172a;">🔍 What-If Single-Flow Inspector</div>
            <p style="color:#475569;font-size:0.88rem;margin:4px 0 0 0;">
                Pick a seed flow from the held-out corpus and tweak key network metadata features to observe how SentinelFlow classifies and explains the flow.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if replay_df is None or bundle is None:
        st.warning("Model bundle or replay sample not found.")
    else:
        avail_classes = sorted(replay_df["attack_group"].unique().tolist())
        sel_cls = st.selectbox("Seed Flow Attack Class", avail_classes)
        seed_row = replay_df[replay_df["attack_group"] == sel_cls].iloc[0]
        base_feats = {
            k: float(v)
            for k, v in seed_row.drop(labels=["flow_id", "label", "attack_group"], errors="ignore").items()
        }

        ic1, ic2, ic3, ic4 = st.columns(4)
        base_feats["destination_port"] = float(ic1.number_input("Destination Port", 0, 65535, int(base_feats.get("destination_port", 80))))
        base_feats["flow_duration"] = float(ic2.number_input("Flow Duration (us)", 0, 120000000, int(base_feats.get("flow_duration", 1000))))
        base_feats["total_fwd_packets"] = float(ic3.number_input("Fwd Packets", 0, 100000, int(base_feats.get("total_fwd_packets", 10))))
        base_feats["syn_flag_count"] = float(ic4.selectbox("SYN Flag", [0, 1], index=int(min(1, base_feats.get("syn_flag_count", 0)))))

        if st.button("⚡ Score Custom Flow", type="primary"):
            res = score_flow(base_feats, mode, api_url, bundle)
            if res:
                prof = get_threat_profile(res)
                r1, r2, r3, r4 = st.columns(4)
                r1.metric("Decision", res["label"])
                r2.metric("Predicted Class", res.get("class") or "Unknown")
                r3.metric("Confidence", f"{res['confidence']*100:.1f}%")
                r4.metric("Anomaly Score", f"{res['anomaly_score']:.3f}")

                if res["reason"]:
                    st.info(f"**Explanation:** {res['reason']}")
                if res["label"] != "benign":
                    st.markdown(f"**Threat Profile:** {prof['title']} ({prof['severity']})")
                    st.write(prof["summary"])
                    st.markdown("**Recommended Mitigations:**")
                    for m in prof["mitigation"]:
                        st.markdown(f"- {m}")


# --- TAB 3: THREAT INTELLIGENCE & SQL ANALYTICS ---
with tab_intel:
    st.subheader("📚 Detected Threat Families & SOC Playbooks")
    for key, prof in THREAT_PROFILES.items():
        with st.expander(f"{prof['title']} — Severity: {prof['severity']} ({prof['mitre_tactic']})", expanded=False):
            st.markdown(f"**Summary:** {prof['summary']}")
            st.markdown(f"**Observed Flow Indicators:** {prof['flow_indicators']}")
            st.markdown("**Recommended SOC Mitigations:**")
            for step in prof["mitigation"]:
                st.markdown(f"- {step}")

    st.markdown("---")
    st.subheader("📉 Evaluation & Explainability Charts")
    chart_files = [
        ("Class Distribution (Log Scale)", "docs/charts/01_class_distribution_log.png"),
        ("Model Comparison (Macro-F1)", "docs/charts/05_model_comparison.png"),
        ("Normalized Confusion Matrix (Test Set)", "docs/charts/03_confusion_matrix.png"),
        ("Zero-Day Detection Recall", "docs/charts/07_zeroday_recall.png"),
    ]
    c1, c2 = st.columns(2)
    for idx, (title, cpath) in enumerate(chart_files):
        p = Path(cpath)
        if p.exists():
            target_col = c1 if idx % 2 == 0 else c2
            target_col.image(str(p), caption=title, use_container_width=True)

    st.markdown("---")
    st.subheader("🗄️ SOC SQL Analytics Library Explorer")
    sql_dir = Path("sql/queries")
    db_path = Path("data/sentinelflow.db")
    if sql_dir.exists() and db_path.exists():
        q_files = sorted([f.name for f in sql_dir.glob("*.sql")])
        selected_q = st.selectbox("Select Analytical SQL Query", q_files)
        raw_sql = (sql_dir / selected_q).read_text(encoding="utf-8")
        st.code(raw_sql, language="sql")

        if st.button("▶️ Execute Query"):
            sql_exec = raw_sql.replace("::numeric", "")
            if "PERCENTILE_CONT" in sql_exec:
                sql_exec = (
                    "SELECT flow_id, attack_group, destination_port, flow_duration, "
                    "ROUND(flow_bytes_s, 2) AS flow_bytes_s FROM flows "
                    "ORDER BY flow_duration DESC LIMIT 100;"
                )
            with sqlite3.connect(db_path) as conn:
                res_df = pd.read_sql_query(sql_exec, conn)
            st.dataframe(res_df, use_container_width=True)
    else:
        st.info("Run `python scripts/run_sql_analytics.py` to populate `data/sentinelflow.db`.")
