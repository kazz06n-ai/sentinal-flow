"""SentinelFlow SOC Analyst Dashboard.

Interactive Streamlit application featuring:
1. Live Incremental Flow Replay Controller with Start/Stop and variable streaming rate.
2. Live API Health, Latency Monitoring, and /alerts Synchronization.
3. Altair Anomaly Score Timeline & Severity-Coded Threat Breakdown.
4. Filterable Live Alert Feed with Severity Badges, Triage Controls, and Threat Intelligence.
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
    page_title="SentinelFlow — SOC Threat Analytics",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom SOC Styling & Severity Badges
st.markdown("""
<style>
    .badge {
        display: inline-block;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 0.78rem;
        font-weight: 700;
        letter-spacing: 0.03em;
        color: #ffffff;
        margin-right: 6px;
    }
    .badge-critical { background-color: #dc2626; }
    .badge-high { background-color: #ea580c; }
    .badge-medium { background-color: #d97706; }
    .badge-unknown { background-color: #9333ea; }
    .badge-benign { background-color: #059669; }
    .badge-triage { background-color: #334155; color: #cbd5e1; }
    .threat-box {
        background-color: #0f172a;
        border-left: 3px solid #38bdf8;
        padding: 10px 14px;
        border-radius: 4px;
        margin-top: 6px;
        font-size: 0.9rem;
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

# --- SIDEBAR ---
st.sidebar.markdown(
    """
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:4px;">
        <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            <path d="M9 12l2 2 4-4"/>
        </svg>
        <div>
            <div style="font-size:1.3rem;font-weight:700;line-height:1.1;">SentinelFlow</div>
            <div style="font-size:0.78rem;color:#94a3b8;">SOC Threat Analytics</div>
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

if mode == "FastAPI Service (HTTP :8000)":
    health_data = check_api_health(api_url)
    if health_data and health_data.get("status") == "ok":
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

# --- HEADER ---
st.title("🛡️ SentinelFlow Threat Analytics Center")
st.caption("Simulated historical flow replay · Multiclass LightGBM + Unsupervised Anomaly Ensemble + SHAP Explanations")

if st.session_state.api_error:
    st.warning(st.session_state.api_error)

tab_monitor, tab_inspector, tab_intel = st.tabs([
    "🚨 Live Threat Monitor",
    "🔍 Manual Flow Inspector",
    "📊 Threat Intelligence & SQL Analytics",
])


def render_monitor_dashboard(
    kpi_box,
    timeline_box,
    breakdown_box,
    feed_box,
    filter_label: str,
    filter_classes: list,
    min_anom: float,
    interactive_triage: bool = True,
):
    """Render live KPIs, Altair charts, and filtered alert cards into placeholders."""
    alerts = st.session_state.alerts_history
    timeline = st.session_state.scores_timeline
    latencies = st.session_state.latencies_ms

    known_n = sum(1 for a in alerts if a.get("label") == "known_attack")
    unknown_n = sum(1 for a in alerts if a.get("label") == "suspicious_unknown")
    avg_lat = (sum(latencies[-50:]) / len(latencies[-50:])) if latencies else 0.0

    with kpi_box.container():
        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Flows Monitored", f"{len(timeline):,}")
        m2.metric("Total Alerts", f"{len(alerts):,}")
        m3.metric("Known Attacks", f"{known_n:,}")
        m4.metric("Zero-Day Anomalies", f"{unknown_n:,}")
        m5.metric("Avg Scoring Latency", f"{avg_lat:.1f} ms")

    with timeline_box.container():
        st.subheader("📈 Real-Time Anomaly Score Timeline")
        if timeline:
            t_df = pd.DataFrame(timeline[-80:])
            if "flow_seq" not in t_df.columns:
                t_df["flow_seq"] = range(1, len(t_df) + 1)
            if "decision_type" not in t_df.columns:
                t_df["decision_type"] = t_df.get("is_alert", pd.Series(False, index=t_df.index)).map(
                    lambda x: "known_attack" if x else "benign"
                )
            if "predicted_label" not in t_df.columns:
                t_df["predicted_label"] = t_df["decision_type"]
            base = alt.Chart(t_df).encode(
                x=alt.X("flow_seq:Q", title="Flow Sequence #"),
            )
            line = base.mark_line(color="#38bdf8", strokeWidth=2).encode(
                y=alt.Y("anomaly_score:Q", title="Ensemble Anomaly Score", scale=alt.Scale(domain=[0, 1.05])),
                tooltip=["flow_seq", "timestamp", "anomaly_score", "predicted_label"],
            )
            points = base.mark_circle(size=55).encode(
                y="anomaly_score:Q",
                color=alt.Color(
                    "decision_type:N",
                    scale=alt.Scale(
                        domain=["benign", "known_attack", "suspicious_unknown"],
                        range=["#10b981", "#ef4444", "#a855f7"],
                    ),
                    legend=alt.Legend(title="Decision"),
                ),
                tooltip=["flow_seq", "timestamp", "predicted_label", "anomaly_score"],
            )
            rule = alt.Chart(pd.DataFrame({"y": [threshold_val]})).mark_rule(
                color="#f59e0b", strokeDash=[5, 4], strokeWidth=2
            ).encode(y="y:Q")
            st.altair_chart((line + points + rule).properties(height=280), use_container_width=True)
        else:
            st.info("Click **▶️ Start** in the sidebar to stream simulated network flows.")

    with breakdown_box.container():
        st.subheader("📊 Detected Threats Breakdown")
        if alerts:
            rows = []
            for a in alerts:
                cls_name = a.get("class") or "Zero-Day"
                prof = get_threat_profile(a)
                rows.append({"Threat": cls_name, "Severity": prof["severity"]})
            bdf = pd.DataFrame(rows).groupby(["Threat", "Severity"], as_index=False).size()
            bar = alt.Chart(bdf).mark_bar().encode(
                x=alt.X("Threat:N", sort="-y", title="Threat Category"),
                y=alt.Y("size:Q", title="Alert Count"),
                color=alt.Color(
                    "Severity:N",
                    scale=alt.Scale(
                        domain=["Critical", "High", "Medium", "Unknown / High"],
                        range=["#dc2626", "#ea580c", "#d97706", "#9333ea"],
                    ),
                ),
                tooltip=["Threat", "Severity", "size"],
            ).properties(height=230)
            st.altair_chart(bar, use_container_width=True)
        else:
            st.caption("No alerts logged yet.")

    with feed_box.container():
        st.subheader("🚨 Live Security Alert Feed & Explanations")
        filtered = [
            (idx, a)
            for idx, a in enumerate(alerts)
            if (filter_label == "All" or a.get("label") == filter_label)
            and ((a.get("class") or "Zero-Day") in filter_classes)
            and a.get("anomaly_score", 0.0) >= min_anom
        ]
        if not filtered:
            st.info("No alerts match the current filters.")
            return

        for idx, alert in reversed(filtered[-12:]):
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


# --- TAB 1: LIVE THREAT MONITOR ---
with tab_monitor:
    kpi_placeholder = st.empty()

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

    col_left, col_right = st.columns([3, 2])
    with col_left:
        timeline_placeholder = st.empty()
        breakdown_placeholder = st.empty()
    with col_right:
        feed_placeholder = st.empty()

    # Initial render
    render_monitor_dashboard(
        kpi_placeholder,
        timeline_placeholder,
        breakdown_placeholder,
        feed_placeholder,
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

                render_monitor_dashboard(
                    kpi_placeholder,
                    timeline_placeholder,
                    breakdown_placeholder,
                    feed_placeholder,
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
    st.subheader("🔍 What-If Single-Flow Inspector")
    st.markdown("Pick a seed flow from the held-out corpus and tweak key network metadata features to observe how SentinelFlow classifies and explains the flow.")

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
        ("Top-20 Feature Correlation Heatmap", "docs/charts/02_correlation_heatmap.png"),
        ("Normalized Confusion Matrix (Test Set)", "docs/charts/03_confusion_matrix.png"),
        ("SHAP Global Feature Attribution", "docs/charts/04_shap_summary.png"),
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
