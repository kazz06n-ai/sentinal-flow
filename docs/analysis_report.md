# SentinelFlow SOC Traffic Analysis Report

## Executive Summary
This report analyzes network flow traffic ingested into the SentinelFlow platform from the CICIDS2017 flow corpus.
- **Total Cleaned Flows**: 113,950
- **Analyzed Feature Dimensions**: 75
- **Unique Traffic Classes**: 8 classes (['Benign', 'DDoS', 'PortScan', 'Botnet', 'Other', 'WebAttack', 'BruteForce', 'DoS'])

## Traffic Composition & Imbalance Analysis
Network traffic is heavily skewed towards baseline benign activity, reflecting authentic enterprise perimeter telemetry:

| Attack Group | Flow Count | Share (%) | SOC Severity |
| :--- | :--- | :--- | :--- |
| **Benign** | 92,000 | 80.74% | Low |
| **DoS** | 7,000 | 6.14% | High |
| **PortScan** | 4,500 | 3.95% | High |
| **DDoS** | 4,000 | 3.51% | Critical |
| **BruteForce** | 3,500 | 3.07% | High |
| **WebAttack** | 1,450 | 1.27% | High |
| **Botnet** | 1,200 | 1.05% | Critical |
| **Other** | 300 | 0.26% | Critical |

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
