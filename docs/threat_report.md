# SentinelFlow — Detailed Threat Intelligence & Detection Report

## 1. Executive Summary
SentinelFlow analyzes **113,950** cleaned network flow records across **8 canonical traffic classes** (`Benign` plus 7 attack families) and supplements supervised classification with an unsupervised zero-day anomaly layer (`suspicious_unknown`).

Across the held-out test partition (**22,790 flows**):
- **Supervised Champion (Tuned LightGBM)**: **0.9428 Macro-F1**, **98.02% accuracy**, **0.21% Benign False-Positive Rate**.
- **Unsupervised Anomaly Ensemble (Isolation Forest + LOF + Z-Score)**: Calibrated at the 99th percentile of benign validation traffic (`threshold = 0.9623`), achieving **0.85% Benign FPR** while flagging **100.00% of PortScan**, **83.79% of DoS**, **83.33% of Other exploits**, and **81.38% of WebAttack** flows without any attack labels during detector training.

---

## 2. Observed Network Telemetry by Threat Family
Measured directly from the ingested flow corpus (`data/sentinelflow.db`):

| Traffic Group | Flows | Share | Avg Duration ($\mu s$) | Avg Packets | Avg Bytes | Avg Packet Size | Top Destination Ports |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Benign** | 92,000 | 80.74% | 1,003,724.9 | 9.0 | 4,955.1 | 558.8 B | 443, 80, 53 |
| **DoS** | 7,000 | 6.14% | 11,850,362.3 | 401.2 | 303,707.7 | 564.3 B | 8080, 443, 80 |
| **PortScan** | 4,500 | 3.95% | 249.1 | 1.2 | 47.9 | 40.0 B | Ephemeral/Random (29307, 19790, 64844) |
| **DDoS** | 4,000 | 3.51% | 35,021,636.3 | 19.1 | 1,108.4 | 57.6 B | 80, 443, 8080 |
| **BruteForce** | 3,500 | 3.07% | 27,632.4 | 32.0 | 3,587.4 | 112.2 B | 21 (FTP), 22 (SSH) |
| **WebAttack** | 1,450 | 1.27% | 200,082.9 | 39.2 | 44,030.1 | 1,108.7 B | 8080, 443, 80 |
| **Botnet** | 1,200 | 1.05% | 7,998,133.2 | 19.5 | 2,805.2 | 144.2 B | 6667, 80, 4444 |
| **Other** | 300 | 0.26% | 4,038,059.2 | 73.0 | 40,324.0 | 552.1 B | 443, 4444, 22 |

---

## 3. Deep-Dive Profiles of Detected Threats

### 3.1 DoS (Hulk, GoldenEye, Slowloris, Slowhttptest)
- **Severity**: High | **MITRE ATT&CK**: Impact (`T1499` Endpoint Denial of Service)
- **How It Works**: Combines high-rate HTTP request floods (`DoS Hulk`, `GoldenEye`) that overwhelm web worker pools with low-and-slow socket-holding attacks (`Slowloris`, `Slowhttptest`) that keep connections open for 10–60 seconds with minimal bytes.
- **Observed Telemetry**: Highest average packet count (**401.2 pkts/flow**) and byte volume (**303.7 KB/flow**), targeting ports `8080`, `443`, and `80`.
- **Detection Behaviour**:
  - Supervised: **98.46% precision**, **72.86% recall**, **0.8374 F1**. Error analysis shows overlap with `DDoS` because both target HTTP/HTTPS ports (`80`, `443`, `8080`) with prolonged/flooding flows.
  - Zero-Day Anomaly Recall: **83.79%** (strongly separated by extreme packet counts and duration tails).
- **SHAP Explanation Example**: `outbound packet count=6.11 raises score; inbound payload volume=12.8 raises score; connection length (duration)=14.8 raises score`.
- **SOC Mitigation**: Enforce strict HTTP header/body timeouts to defeat Slowloris, apply per-IP connection limits on `80/443/8080`, and enable upstream rate-limiting.

### 3.2 DDoS (Distributed Denial of Service)
- **Severity**: Critical | **MITRE ATT&CK**: Impact (`T1498` Network Denial of Service)
- **How It Works**: Distributed flood saturating target HTTP/HTTPS services across multiple source hosts.
- **Observed Telemetry**: Longest average duration (**35.02 s**) with small mean packet size (**57.6 B**) concentrated on ports `80`, `443`, and `8080`.
- **Detection Behaviour**:
  - Supervised: **67.35% precision**, **98.00% recall**, **0.7984 F1** (some `DoS` flows are predicted as `DDoS` due to shared HTTP target ports).
  - Zero-Day Anomaly Recall: **44.50%** (moderate per-flow anomaly score because individual distributed flows look less extreme than single-source `DoS` floods).
- **SOC Mitigation**: Trigger BGP/edge scrubbing, enable SYN cookies, and rate-limit offending ASN/IP prefixes.

### 3.3 PortScan (Network Reconnaissance)
- **Severity**: Medium | **MITRE ATT&CK**: Discovery (`T1046` Network Service Discovery)
- **How It Works**: Rapid sequential or randomized TCP SYN probes across thousands of ports to map open services and firewall boundaries.
- **Observed Telemetry**: Shortest duration (**249.1 us**), fewest packets (**1.2 pkts/flow**), tiny fixed packet size (**40.0 B**), and widely dispersed destination ports (`29307`, `19790`, `64844`, etc.).
- **Detection Behaviour**:
  - Supervised: **99.89% precision**, **100.00% recall**, **0.9994 F1**.
  - Zero-Day Anomaly Recall: **100.00%** — the most unmistakable unsupervised signature due to extreme short duration + SYN flag + random port combination.
- **SOC Mitigation**: Correlate source IP across swept destination ports, block/quarantine the scanning host at the perimeter, and audit any ports that responded with `SYN-ACK`.

### 3.4 BruteForce (FTP-Patator & SSH-Patator)
- **Severity**: High | **MITRE ATT&CK**: Credential Access (`T1110` Brute Force)
- **How It Works**: Automated credential-guessing loops against FTP (`21`) and SSH (`22`) authentication daemons.
- **Observed Telemetry**: Tightly clustered on ports `21` (2,000 flows) and `22` (1,500 flows) with uniform **32.0 pkts/flow** and **27.6 ms** average duration.
- **Detection Behaviour**:
  - Supervised: **100.00% precision**, **100.00% recall**, **1.0000 F1**.
  - Zero-Day Anomaly Recall: **24.71%** — individual login attempts resemble normal short SSH/FTP sessions, demonstrating why supervised signatures (or cross-flow frequency aggregation) are essential alongside anomaly detection.
- **SOC Mitigation**: Enforce `fail2ban` / lockout thresholds, disable SSH password authentication in favor of keys, and restrict ports `21/22` to bastion/VPN allowlists.

### 3.5 WebAttack (Brute Force, XSS, SQL Injection)
- **Severity**: High | **MITRE ATT&CK**: Initial Access (`T1190` Exploit Public-Facing Application)
- **How It Works**: Malicious HTTP requests carrying SQLi, XSS, or credential payloads against web applications.
- **Observed Telemetry**: Largest average packet size in the corpus (**1,108.7 B**) and high average payload (**44.0 KB/flow**) on ports `8080`, `443`, and `80`.
- **Detection Behaviour**:
  - Supervised: **87.78% precision**, **94.14% recall**, **0.9085 F1**.
  - Zero-Day Anomaly Recall: **81.38%** (flagged by abnormal payload size and transfer geometry).
- **SOC Mitigation**: Inspect WAF/web access logs for the flagged flow's timestamp/port, enforce OWASP CRS rules, and verify input sanitization.

### 3.6 Botnet (C2 Beaconing)
- **Severity**: Critical | **MITRE ATT&CK**: Command and Control (`T1071`, `T1573`)
- **How It Works**: Compromised internal endpoints maintaining periodic C2 channels over IRC (`6667`), custom (`4444`), or HTTP (`80`) ports.
- **Observed Telemetry**: Average duration **8.00 s**, **19.5 pkts/flow**, **2,805.2 B/flow**, primarily on ports `6667`, `80`, and `4444`.
- **Detection Behaviour**:
  - Supervised: **100.00% precision**, **100.00% recall**, **1.0000 F1**.
  - Zero-Day Anomaly Recall: **0.83%** — an honest limitation documented in [`docs/zero_day_report.md`](file:///d:/sentinal%20flow/docs/zero_day_report.md). Low-volume C2 beacons intentionally mimic normal benign packet sizes and rates, making single-flow unsupervised detection difficult without temporal periodicity features.
- **SOC Mitigation**: Isolate the internal host immediately, inspect endpoint process trees (EDR) owning ports `6667/4444`, and block C2 destinations at DNS/firewall.

### 3.7 Other (Infiltration & Heartbleed)
- **Severity**: Critical | **MITRE ATT&CK**: Exploitation / Exfiltration (`T1190`, `T1041`)
- **How It Works**: Specialized high-impact exploits including TLS Heartbleed memory leakage (`443`) and post-exploitation infiltration/reverse shells (`4444`, `22`).
- **Observed Telemetry**: **4.04 s** average duration, **73.0 pkts/flow**, **40.3 KB/flow** on ports `443`, `4444`, and `22`.
- **Detection Behaviour**:
  - Supervised: **100.00% precision**, **100.00% recall**, **1.0000 F1**.
  - Zero-Day Anomaly Recall: **83.33%**.
- **SOC Mitigation**: Patch OpenSSL/TLS libraries, rotate private keys/certificates, and perform host forensics on any outbound `4444` sessions.

### 3.8 Zero-Day (`suspicious_unknown`)
- **Trigger Condition**: Supervised confidence `< 0.80` (or predicted `Benign`) **AND** unsupervised ensemble score $\ge 0.9623$.
- **Why It Matters**: Catches novel attacks not yet in the classifier's training set (e.g., new scanning tools, volumetric anomalies, or malformed exploit payloads) and attaches top-3 Z-score feature deviations (`+Nσ from normal`) so analysts know exactly which traffic attribute broke baseline.
