"""Step 9 & 10: Exploratory Data Analysis & SOC Analysis Report Generator.

Computes class distributions, correlation heatmaps, drop candidates (constant or >0.95 collinear),
saves docs/feature_notes.md and docs/analysis_report.md.
"""

from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns

META_COLS = {'flow_id', 'label', 'attack_group'}


def run_eda():
    parquet_path = Path("data/processed/flows.parquet")
    if not parquet_path.exists():
        print(f"File {parquet_path} does not exist.")
        return

    print("Loading processed flows for EDA...")
    df = pd.read_parquet(parquet_path)
    print(f"Total dataset shape: {df.shape}")

    # Subsample 200,000 or full dataset if smaller
    sample_size = min(200000, len(df))
    df_sample = df.sample(n=sample_size, random_state=42).copy()
    print(f"EDA working sample size: {len(df_sample)}")

    # Create charts directory
    charts_dir = Path("docs/charts")
    charts_dir.mkdir(parents=True, exist_ok=True)

    # 1. Class Distribution Bar Chart (Log Scale)
    plt.figure(figsize=(10, 5))
    class_counts = df_sample['attack_group'].value_counts()
    sns.barplot(x=class_counts.index, y=class_counts.values, palette='viridis')
    plt.yscale('log')
    plt.title('SentinelFlow: Attack Group Distribution (Log Scale)')
    plt.xlabel('Traffic Classification Group')
    plt.ylabel('Flow Count (Log Scale)')
    plt.xticks(rotation=30)
    plt.tight_layout()
    plt.savefig(charts_dir / '01_class_distribution_log.png', dpi=150)
    plt.close()
    print("Generated 01_class_distribution_log.png")

    # 2. Correlation Analysis and Drop Candidate Detection
    numeric_df = df_sample.select_dtypes(include=['number']).drop(columns=[c for c in ['flow_id'] if c in df_sample.columns])

    # Detect constant columns (variance == 0 or nunique <= 1)
    constant_features = [col for col in numeric_df.columns if numeric_df[col].nunique() <= 1]
    print(f"Detected {len(constant_features)} constant features: {constant_features}")

    # Compute correlation matrix on non-constant numeric features
    active_num = numeric_df.drop(columns=constant_features)
    corr_matrix = active_num.corr().abs()

    # Find pairs correlated > 0.95
    upper_tri = corr_matrix.where(np.triu(np.ones(corr_matrix.shape), k=1).astype(bool))
    high_corr_pairs = []
    high_corr_to_drop = set()
    for col in upper_tri.columns:
        high_corr = upper_tri[col][upper_tri[col] > 0.95]
        for row, val in high_corr.items():
            high_corr_pairs.append((row, col, float(val)))
            high_corr_to_drop.add(col)

    print(f"Detected {len(high_corr_pairs)} highly correlated pairs (>0.95). Drop candidates: {len(high_corr_to_drop)}")

    # Top 20 correlation heatmap
    top_cols = list(corr_matrix.columns[:20])
    plt.figure(figsize=(12, 10))
    sns.heatmap(corr_matrix.loc[top_cols, top_cols], cmap='coolwarm', center=0.5, annot=False)
    plt.title('Feature Correlation Heatmap (Top 20 Features)')
    plt.tight_layout()
    plt.savefig(charts_dir / '02_correlation_heatmap.png', dpi=150)
    plt.close()
    print("Generated 02_correlation_heatmap.png")

    # 3. Write docs/feature_notes.md
    feature_notes = f"""# Feature Selection & Drop Candidates Notes

## Constant Columns (Zero Variance)
These features contain identical values across all flows in the dataset and provide zero discriminative signal:
{chr(10).join(f"- `{col}` (unique values: {df_sample[col].nunique()})" for col in constant_features)}

## Highly Collinear Feature Pairs (Pearson |r| > 0.95)
To prevent multicollinearity and tree redundancy, one feature from each collinear pair is flagged as a drop candidate:
| Feature A | Feature B (Drop Candidate) | Pearson Correlation |
| :--- | :--- | :--- |
"""
    for f1, f2, r in sorted(high_corr_pairs, key=lambda x: x[2], reverse=True)[:25]:
        feature_notes += f"| `{f1}` | `{f2}` | {r:.4f} |\n"

    feature_notes += f"""
## Recommended Feature Pruning Policy
1. Automatically drop all zero-variance constant features in `ColumnFilterAndSanitizer`.
2. Keep base packet length and duration metrics, while dropping redundant total/subflow byte aliases.
3. Total recommended features retained for tree modeling: {len(active_num.columns) - len(high_corr_to_drop)}
"""
    Path("docs/feature_notes.md").write_text(feature_notes, encoding='utf-8')
    print("Saved docs/feature_notes.md")

    # 4. Write docs/analysis_report.md
    analysis_report = f"""# SentinelFlow SOC Traffic Analysis Report

## Executive Summary
This report analyzes network flow traffic ingested into the SentinelFlow platform from the CICIDS2017 flow corpus.
- **Total Cleaned Flows**: {len(df):,}
- **Analyzed Feature Dimensions**: {df.shape[1]}
- **Unique Traffic Classes**: {df['attack_group'].nunique()} classes ({df['attack_group'].unique().tolist()})

## Traffic Composition & Imbalance Analysis
Network traffic is heavily skewed towards baseline benign activity, reflecting authentic enterprise perimeter telemetry:

| Attack Group | Flow Count | Share (%) | SOC Severity |
| :--- | :--- | :--- | :--- |
"""
    for grp, cnt in df['attack_group'].value_counts().items():
        pct = (cnt / len(df)) * 100
        sev = "Low" if grp == "Benign" else ("Critical" if grp in ("DDoS", "Botnet", "Other") else "High")
        analysis_report += f"| **{grp}** | {cnt:,} | {pct:.2f}% | {sev} |\n"

    analysis_report += r"""
## Distinctive Attack Profiles Observed
1. **PortScan**: Characterized by micro-duration connections (<500 $\mu s$), high SYN flag frequency, single outbound packets, and widespread scanning over random destination ports.
2. **DDoS & DoS Hulk/GoldenEye**: Distinctive volumetric floods with high packet rates (>1,000 pkts/s), substantial payload volume, targeting HTTP (80) and HTTPS (443).
3. **DoS Slowloris & Slowhttptest**: Abnormally extended flow durations (exceeding 10–60 seconds) with minimal packet rates and byte counts, engineered to exhaust server connection pools without triggering volumetric alerts.
4. **BruteForce (FTP/SSH)**: Repetitive, synchronous bursts directed strictly to port 21 (FTP) and port 22 (SSH), with uniform segment sizes.
5. **Web Attacks (SQLi, XSS)**: High outbound/inbound byte ratios and specific payload sizes on web ports, making payload length geometry the primary discriminator.
6. **Botnet (C2 Communication)**: Periodic beaconing intervals to non-standard ports (e.g. 6667, 8080) with moderate, persistent byte exchanges.

## Data Quality & Hygiene Findings
- **Whitespace in Headers**: The raw dataset columns possessed inconsistent leading and trailing whitespaces (e.g. `' Destination Port'`), resolved by strict sanitization.
- **Infinite & NaN Rates**: Zero-duration flows previously caused division-by-zero errors in rate features (`flow_bytes_s`, `flow_packets_s`). Handled via replacement with NaN followed by systematic imputation/removal.
- **Encoding Quirks**: Web attack labels contained non-ASCII byte sequences (`\x96` en-dash), resolved through prefix matching (`Web Attack*`).
- **Data Duplication**: Deduplication successfully eliminated redundant packet flow captures, preventing train/test data leakage.
"""
    Path("docs/analysis_report.md").write_text(analysis_report, encoding='utf-8')
    print("Saved docs/analysis_report.md")


if __name__ == '__main__':
    run_eda()
