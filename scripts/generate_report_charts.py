"""Generate clean, publication-grade explanatory charts for SentinelFlow_Project_Report.pdf
using exact verified measurements from docs/results.md and docs/zero_day_report.md.
"""

from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

CHARTS_DIR = Path("docs/charts")
CHARTS_DIR.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["Segoe UI", "Arial", "DejaVu Sans"],
    "axes.edgecolor": "#cbd5e1",
    "axes.linewidth": 0.9,
})


def make_model_comparison_chart():
    models = [
        "Dummy\n(Most Frequent)",
        "LinearSVC\n(Sampled)",
        "Random Forest\n(Balanced)",
        "XGBoost\n(Default)",
        "LightGBM\n(Default)",
        "LightGBM\n(Optuna Tuned)",
    ]
    scores = [0.1117, 0.7642, 0.9348, 0.9353, 0.9429, 0.9428]
    colors = ["#94a3b8", "#64748b", "#3b82f6", "#6366f1", "#0ea5e9", "#059669"]

    fig, ax = plt.subplots(figsize=(9.5, 4.3))
    bars = ax.barh(models, scores, color=colors, height=0.62, edgecolor="#0f172a", linewidth=0.6)
    ax.set_xlim(0, 1.08)
    ax.set_xlabel("Held-Out Test Macro-F1 Score (Higher is Better)", fontsize=10, fontweight="bold", color="#0f172a")
    ax.set_title("Model Comparison on Identical 22,790-Flow Held-Out Test Split", fontsize=12, fontweight="bold", color="#0f172a", pad=10)
    ax.grid(axis="x", linestyle="--", alpha=0.4, color="#94a3b8")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    for bar, val in zip(bars, scores):
        ax.text(val + 0.015, bar.get_y() + bar.get_height() / 2, f"{val:.4f}",
                va="center", ha="left", fontsize=9.5, fontweight="bold", color="#0f172a")

    plt.tight_layout()
    plt.savefig(CHARTS_DIR / "05_model_comparison.png", dpi=170)
    plt.close()


def make_per_class_metrics_chart():
    classes = ["Benign", "Botnet", "BruteForce", "Other", "PortScan", "WebAttack", "DoS", "DDoS"]
    precision = [0.9991, 1.0000, 1.0000, 1.0000, 0.9989, 0.8778, 0.9846, 0.6735]
    recall = [0.9979, 1.0000, 1.0000, 1.0000, 1.0000, 0.9414, 0.7286, 0.9800]
    f1 = [0.9985, 1.0000, 1.0000, 1.0000, 0.9994, 0.9085, 0.8374, 0.7984]

    x = np.arange(len(classes))
    w = 0.26

    fig, ax = plt.subplots(figsize=(10.5, 4.4))
    b1 = ax.bar(x - w, precision, width=w, label="Precision", color="#0284c7")
    b2 = ax.bar(x, recall, width=w, label="Recall", color="#10b981")
    b3 = ax.bar(x + w, f1, width=w, label="F1-Score", color="#6366f1")

    ax.set_ylim(0, 1.14)
    ax.set_xticks(x)
    ax.set_xticklabels(classes, fontsize=9.5, fontweight="bold", color="#0f172a")
    ax.set_ylabel("Score (0.0 – 1.0)", fontsize=10, fontweight="bold", color="#0f172a")
    ax.set_title("Per-Class Detection Performance (Optuna-Tuned LightGBM Champion)", fontsize=12, fontweight="bold", color="#0f172a", pad=10)
    ax.grid(axis="y", linestyle="--", alpha=0.4, color="#94a3b8")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="lower left", ncol=3, frameon=True, facecolor="#ffffff", edgecolor="#cbd5e1")

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            if h < 0.99:
                ax.text(bar.get_x() + bar.get_width() / 2, h + 0.015, f"{h:.2f}",
                        ha="center", va="bottom", fontsize=7.5, color="#334155", fontweight="bold")

    plt.tight_layout()
    plt.savefig(CHARTS_DIR / "06_per_class_metrics.png", dpi=170)
    plt.close()


def make_zeroday_recall_chart():
    groups = [
        "PortScan (Recon)",
        "DoS (Flood & Slowloris)",
        "Other (Infiltration / Heartbleed)",
        "WebAttack (SQLi / XSS)",
        "DDoS (Distributed Flood)",
        "BruteForce (FTP / SSH)",
        "Botnet (C2 Beaconing)",
        "Benign (False-Positive Control)",
    ]
    recalls = [100.00, 83.79, 83.33, 81.38, 44.50, 24.71, 0.83, 0.85]
    colors = ["#059669", "#0284c7", "#0284c7", "#0ea5e9", "#f59e0b", "#f97316", "#ef4444", "#64748b"]

    fig, ax = plt.subplots(figsize=(9.5, 4.4))
    y_pos = np.arange(len(groups))
    bars = ax.barh(y_pos, recalls, color=colors, height=0.6, edgecolor="#0f172a", linewidth=0.6)
    ax.set_yticks(y_pos)
    ax.set_yticklabels(groups, fontsize=9.2, fontweight="bold", color="#0f172a")
    ax.invert_yaxis()
    ax.set_xlim(0, 114)
    ax.set_xlabel("Flagged by Unsupervised Anomaly Layer at 99th-Percentile Threshold (%)", fontsize=9.5, fontweight="bold", color="#0f172a")
    ax.set_title("Zero-Day Detection Recall (Trained Strictly on Benign Traffic — Zero Attack Labels)", fontsize=11.5, fontweight="bold", color="#0f172a", pad=10)
    ax.axvline(1.0, color="#dc2626", linestyle="--", linewidth=1.2, label="1.0% Nominal Benign FPR Budget")
    ax.grid(axis="x", linestyle="--", alpha=0.4, color="#94a3b8")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="lower right", frameon=True, facecolor="#ffffff", edgecolor="#cbd5e1", fontsize=8.5)

    for bar, val in zip(bars, recalls):
        ax.text(val + 1.5, bar.get_y() + bar.get_height() / 2, f"{val:.2f}%",
                va="center", ha="left", fontsize=9, fontweight="bold", color="#0f172a")

    plt.tight_layout()
    plt.savefig(CHARTS_DIR / "07_zeroday_recall.png", dpi=170)
    plt.close()


def make_clean_feature_importance_chart():
    # Load model bundle and plot clean top-12 features by LightGBM split/gain importance
    import joblib
    bundle = joblib.load("models/sentinelflow_v1.joblib")
    clf = bundle["classifier"]
    names = np.array(bundle["feature_names"])
    importances = clf.feature_importances_
    top_idx = np.argsort(importances)[-12:]

    fig, ax = plt.subplots(figsize=(9.5, 4.3))
    bars = ax.barh(names[top_idx], importances[top_idx], color="#0284c7", height=0.62, edgecolor="#0f172a", linewidth=0.5)
    ax.set_xlabel("LightGBM Feature Split Importance (Decision Contribution)", fontsize=9.5, fontweight="bold", color="#0f172a")
    ax.set_title("Top 12 Network Flow Features Driving Attack Classification", fontsize=11.5, fontweight="bold", color="#0f172a", pad=10)
    ax.grid(axis="x", linestyle="--", alpha=0.4, color="#94a3b8")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.set_xlim(0, max(importances[top_idx]) * 1.15)

    for bar, val in zip(bars, importances[top_idx]):
        ax.text(val + max(importances[top_idx]) * 0.015, bar.get_y() + bar.get_height() / 2, f"{int(val)}",
                va="center", ha="left", fontsize=8.5, fontweight="bold", color="#0f172a")

    plt.tight_layout()
    plt.savefig(CHARTS_DIR / "08_top_features.png", dpi=170)
    plt.close()


def main():
    make_model_comparison_chart()
    make_per_class_metrics_chart()
    make_zeroday_recall_chart()
    make_clean_feature_importance_chart()
    print("Generated 4 new explanatory charts in docs/charts/.")


if __name__ == "__main__":
    main()
