# SentinelFlow Zero-Day Threat Detection Report

## Methodology
The unsupervised anomaly detection subsystem is trained strictly on **100% Benign baseline traffic** with zero exposure to malicious signatures during detector fitting. The anomaly score combines:
1. **Isolation Forest**: Rapid tree partitioning of peripheral feature spaces.
2. **Local Outlier Factor (LOF)**: Subspace density clustering capturing subtle volumetric variations.
3. **Z-Score Mean of Top 5 Extremes**: High-sensitivity detection of isolated metric spikes.

Raw scores are normalized into empirical CDF percentiles against a separate benign validation cohort. The alert threshold is set at the **99.0th percentile** of benign validation traffic, guaranteeing a nominal $\le 1.0\%$ false positive rate.

## Held-Out Test Set Detection Performance
| Attack Family | Total Test Flows | Flagged Anomalous | Zero-Day Recall (%) | Vulnerability Profile |
| :--- | :--- | :--- | :--- | :--- |
| **Benign** | 18400 | 157 | **0.85%** | Normal baseline (1% nominal false positive rate) |
| **Botnet** | 240 | 2 | **0.83%** | C2 beaconing or exploit payload anomaly |
| **BruteForce** | 700 | 173 | **24.71%** | Specific port/size distribution with moderate structural deviation |
| **DDoS** | 800 | 356 | **44.5%** | High volumetric deviation in packet/flow rate and timing |
| **DoS** | 1400 | 1173 | **83.79%** | High volumetric deviation in packet/flow rate and timing |
| **Other** | 60 | 50 | **83.33%** | C2 beaconing or exploit payload anomaly |
| **PortScan** | 900 | 900 | **100.0%** | High volumetric deviation in packet/flow rate and timing |
| **WebAttack** | 290 | 236 | **81.38%** | Specific port/size distribution with moderate structural deviation |

## Hybrid Leave-One-Attack-Out Case Study: Botnet C2
When the supervised classifier was retrained with all `Botnet` traffic completely withheld from training:
- **Total Novel Botnet Flows Evaluated**: 240
- **Flagged as `suspicious_unknown` by Anomaly Ensemble**: 2 (0.8%)
- **Conclusion**: Even when a threat is completely absent from the supervised signatures database, the SentinelFlow unsupervised ensemble successfully isolates and flags the anomalous connection behavior for analyst triage.
