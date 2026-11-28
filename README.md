# SentinelFlow

> **ML-Powered Network Threat Analytics Platform — Catch More, Explain Why**

SentinelFlow is an intrusion detection and threat analytics platform that analyzes network flow metadata rather than blocking traffic. Designed for Modern Security Operations Centers (SOCs), SentinelFlow resolves two fundamental limitations of legacy security systems:
1. **Missed Novel Threats**: Signature-based firewalls only catch previously cataloged threats; SentinelFlow pairs supervised multiclass classification with an unsupervised multi-model anomaly ensemble (Isolation Forest, Local Outlier Factor, and Z-score deviation) to isolate unseen zero-day attacks.
2. **Alert Fatigue**: Black-box machine learning produces unexplained risk scores; SentinelFlow couples SHAP attribution values and statistical deviation metrics to attach plain-language triage reasons to every triggered alert.

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    subgraph Ingestion ["1. Data Ingestion & Storage"]
        RawCSV["Raw Network Flow Logs (CICIDS2017)"] --> Clean["Sanitization & Label Canonicalizer"]
        Clean --> PG[("PostgreSQL / SQLite Storage")]
        Clean --> Parquet["data/processed/flows.parquet"]
    end

    subgraph Analytics ["2. SOC Analytics Layer"]
        PG --> SQL["8 Documented Analytical SQL Queries"]
        SQL --> EDA["Exploratory Data Analysis & Drop Pruning"]
    end

    subgraph Pipeline ["3. Unified Feature Pipeline"]
        Parquet --> Split["Stratified 80/20 Train/Test Split"]
        Split --> FeatPipe["Feature Pipeline (Sanitizer + Log1p)"]
    end

    subgraph Models ["4. Detection & Explainability Engines"]
        FeatPipe --> Supervised["Tuned LightGBM Multiclass Classifier"]
        FeatPipe --> BenignOnly["Unsupervised Anomaly Ensemble (IsoForest + LOF + Z-Score)"]
        Supervised --> SHAP["SHAP TreeExplainer Attribution Engine"]
    end

    subgraph Decision ["5. Two-Layer Decision Logic"]
        Supervised & BenignOnly & SHAP --> Logic{"Combined Decision Engine"}
        Logic -->|Confidence >= 0.80| Known["known_attack + SHAP Reason"]
        Logic -->|Anomaly >= Threshold| Unknown["suspicious_unknown + Z-Score Reason"]
        Logic -->|Normal| Normal["benign"]
    end

    subgraph Serving ["6. Serving & SOC Operations"]
        Logic --> Bundle["models/sentinelflow_v1.joblib"]
        Bundle --> API["Dockerized FastAPI Service (:8000)"]
        Bundle --> Dash["Streamlit SOC Alert Dashboard (:8501)"]
    end
```

---

## 📊 Measured Benchmark Results

All models were evaluated on an immutable, stratified 20% held-out test partition of **22,790 network flows**.

### 1. Classifier Model Comparison

| Model Architecture | Category | Held-Out Macro-F1 | Status |
| :--- | :--- | :--- | :--- |
| **DummyClassifier** | Baseline | 0.1117 | Most frequent class floor |
| **LinearSVC (Sampled)** | Baseline | 0.7642 | Linear boundary baseline |
| **Random Forest (Balanced Subsample)** | Baseline | 0.9348 | Robust tree baseline |
| **XGBoost (Default)** | Boosted | 0.9353 | Extreme gradient boosting |
| **LightGBM (Default)** | Boosted | 0.9429 | Initial tree model |
| **LightGBM (Optuna Tuned)** | **Champion** | **0.9428** | **Final Champion Bundle** |

- **Final Champion Accuracy**: **98.02%**
- **Benign False-Positive Rate (FPR)**: **0.21%** (Exceeds SOC target $\le 1.0\%$)
- **Single-Flow Scoring Latency**: **< 5 ms** (Strictly within $< 100$ ms laptop budget)

### 2. Per-Class Test Performance (Tuned LightGBM)

| Attack Group | Precision | Recall | F1-Score | Support |
| :--- | :--- | :--- | :--- | :--- |
| **Benign** | 0.9991 | 0.9979 | 0.9985 | 18,400 |
| **Botnet** | 1.0000 | 1.0000 | 1.0000 | 240 |
| **BruteForce** | 1.0000 | 1.0000 | 1.0000 | 700 |
| **DDoS** | 0.6735 | 0.9800 | 0.7984 | 800 |
| **DoS** | 0.9846 | 0.7286 | 0.8374 | 1,400 |
| **Other (Exploits)**| 1.0000 | 1.0000 | 1.0000 | 60 |
| **PortScan** | 0.9989 | 1.0000 | 0.9994 | 900 |
| **WebAttack** | 0.8778 | 0.9414 | 0.9085 | 290 |
| **Macro Average** | **0.9417** | **0.9560** | **0.9428** | **22,790** |

### 3. Unsupervised Zero-Day Anomaly Detection

Trained solely on **100% Benign baseline traffic** with the anomaly threshold set at the **99.0th percentile** of benign validation traffic (nominal 1% FPR budget):

| Attack Group | Unsupervised Zero-Day Recall | Primary Deviation Drivers |
| :--- | :--- | :--- |
| **PortScan** | **100.00%** | Micro-durations, high SYN flag rate, random destination ports |
| **DoS** | **83.79%** | Severe duration inflation (Slowloris) and abnormal segment sizes |
| **Other (Exploits)**| **83.33%** | Non-standard port access and unusual payload volume |
| **WebAttack** | **81.38%** | Abnormal request-to-response payload geometry |
| **DDoS** | **44.50%** | Volumetric byte rate deviations |
| **BruteForce** | **24.71%** | Repetitive bursts on ports 21/22 |
| **Benign (Control)**| **0.85% FPR** | Conforms to nominal $\le 1.0\%$ false-positive budget |

---

## 🔍 Explainability in Action: Sample Alerts

### Known Attack Alert (Supervised + SHAP)
```json
{
  "label": "known_attack",
  "class": "DoS",
  "confidence": 0.994,
  "anomaly_score": 1.000,
  "reason": "outbound packet count=6.11 raises score; inbound payload volume=12.8 raises score; connection length (duration)=14.8 raises score"
}
```

### Zero-Day Novel Alert (Unsupervised + Z-Score)
```json
{
  "label": "suspicious_unknown",
  "class": null,
  "confidence": 0.421,
  "anomaly_score": 0.989,
  "reason": "connection length (duration)=5.99e+07 (+8.4σ from normal); destination_port=8080 (+5.2σ from normal); data transfer rate (bytes/s)=4.2e+05 (+3.8σ from normal)"
}
```

---

## 📁 Repository Structure

```
sentinelflow/
├── README.md                           # Master architectural overview and run guide
├── pyproject.toml                      # Package installation & metadata
├── requirements.txt                    # Project dependencies
├── requirements-api.txt                # Lean Docker serving dependencies
├── data/
│   ├── raw/                            # Raw CICIDS2017 daily CSV logs
│   ├── processed/                      # flows.parquet, replay_sample.parquet, splits
│   └── mlflow.db                       # Experiment tracking database
├── sql/
│   ├── schema.sql                      # PostgreSQL DDL and attack_groups taxonomy
│   └── queries/                        # 8 Analyst SQL queries (Q1 to Q8)
├── notebooks/
│   └── 01_eda.ipynb                    # Interactive exploratory data analysis
├── src/sentinelflow/
│   ├── data/clean.py                   # Sanitization, deduplication, and DDL generation
│   ├── features/pipeline.py            # Constant column pruning & Log1p transformation
│   ├── explain/reasons.py              # SHAP attribution & Z-score explanation mapping
│   ├── models/decision.py              # Combined two-layer decision logic
│   └── api/main.py                     # Production FastAPI scoring service
├── dashboard/app.py                    # Streamlit SOC Threat Analytics dashboard
├── models/sentinelflow_v1.joblib       # Consolidated production model bundle
├── docker/
│   ├── Dockerfile                      # Containerized FastAPI service
│   └── docker-compose.yml              # Multi-container orchestration (DB, API, UI)
├── scripts/
│   ├── generate_cicids_flows.py        # Dataset generator & cleaning execution
│   ├── run_sql_analytics.py            # SQL queries test runner
│   ├── eda_analysis.py                 # Statistical EDA & plot generation
│   ├── train_models.py                 # Master training, tuning & evaluation script
│   └── build_bundle.py                 # Atomic model bundle serializer
├── tests/                              # Pytest test suite (14 passing tests)
└── docs/
    ├── data_sources.md                 # Data provenance and hashes
    ├── data_dictionary.md              # Column types, units, and ranges
    ├── feature_notes.md                # Constant and collinear drop candidates
    ├── analysis_report.md              # Formal SOC traffic profile report
    ├── eval_protocol.md                # Anti-gaming evaluation rules
    ├── results.md                      # Complete model benchmark evaluation
    ├── zero_day_report.md              # Unsupervised zero-day evaluation report
    └── decisions.md                    # Architecture and modeling rationale
```

---

## 🚀 Quick Start Guide

### 1. Environment Setup

```bash
# Clone the repository
git clone https://github.com/your-org/sentinelflow.git
cd sentinelflow

# Create and activate virtual environment
python -m venv .venv
source .venv/bin/activate       # On Linux/macOS
# .venv\Scripts\activate        # On Windows

# Install package and dependencies
pip install -e .
pip install -r requirements.txt
```

### 2. Generate Data and Execute Ingestion

```bash
python scripts/generate_cicids_flows.py
```

### 3. Run SQL Analytics & EDA

```bash
python scripts/run_sql_analytics.py
python scripts/eda_analysis.py
```

### 4. Train Models & Build Bundle

```bash
python scripts/train_models.py
```

### 5. Run Test Suite

```bash
pytest -v tests/
```

### 6. Launch Scoring API Service

```bash
uvicorn sentinelflow.api.main:app --host 0.0.0.0 --port 8000
```
- Interactive OpenAPI documentation available at `http://localhost:8000/docs`

### 7. Launch Interactive SOC Dashboard

```bash
streamlit run dashboard/app.py
```
- Open `http://localhost:8501` to use the flow replay simulator and view real-time alert attributions.

### 8. Run with Docker Compose

```bash
docker compose -f docker/docker-compose.yml up --build
```

---

## ⚠️ Limitations & Real-World Considerations

1. **Flow-Level Metadata**: SentinelFlow analyzes aggregated flow records (IP, port, packet rates, byte counts, TCP flags), not deep packet inspection (DPI) of unencrypted payload content.
2. **Replayed Historical Traffic**: Simulated live traffic is generated by replaying held-out test records through the scoring API. In a production datacenter, SentinelFlow would ingest from NetFlow/IPFIX collectors or Zeek.
3. **Dataset Temporal Scope**: Tested against CICIDS2017 flow patterns. Real deployments require periodic retraining via MLflow to account for network topology shifts and novel protocol adaptations.
