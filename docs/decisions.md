# Architectural & Technical Decisions Log

This document records the architectural decisions, trade-offs, and justifications made in the SentinelFlow platform.

## Decision 1: Metric Choice — Macro-F1 over Accuracy / Weighted F1
- **Context**: In network traffic analytics, benign traffic naturally outnumbers attack traffic by orders of magnitude (often 85:15 or 90:10). Rare attacks (e.g. Web Attacks, Botnet C2, Brute Force) represent only 1-3% of traffic.
- **Decision**: Adopt unweighted Macro-F1 as the primary optimization metric.
- **Justification**: A naive model predicting "Benign" for everything gets ~85% accuracy. Weighted F1 is dominated by the benign majority. Macro-F1 treats every attack class with equal importance, ensuring rare attacks cannot be ignored.

## Decision 2: Feature Transformation Pipeline — Log1p for Heavy-Tailed Flows
- **Context**: Network flow distributions (bytes, duration in microseconds, packet counts) span up to 8 orders of magnitude and follow heavy-tailed power-law distributions.
- **Decision**: Apply $\log(1 + x)$ transformations to non-negative volume, duration, and rate features (`flow_duration`, `total_fwd_packets`, `total_length_of_fwd_packets`, `flow_bytes_s`, etc.).
- **Justification**: Stabilizes variance, compresses extreme packet bursts, and accelerates gradient-boosted tree and distance-based metric convergence without dropping legitimate high-volume flow signals.

## Decision 3: Anomaly Ensemble — Isolation Forest + LOF + Z-Score
- **Context**: Supervised models only detect known signatures. Unsupervised models must detect zero-day threats. However, single outlier models have structural blind spots:
  - Isolation Forest isolates global outliers well via recursive partitioning.
  - Local Outlier Factor (LOF) identifies density drops in clustered subspaces.
  - Z-Score detects single-feature extreme spikes.
- **Decision**: Combine all three by converting raw anomaly scores to percentiles relative to benign validation traffic and taking the mean.
- **Justification**: The ensemble yields a robust, bounded $[0, 1]$ anomaly score with significantly fewer false alarms than any individual detector.

## Decision 4: Subsampling LOF for Scalability
- **Context**: LOF has $O(N^2)$ distance computation complexity and high memory consumption on datasets with hundreds of thousands of rows.
- **Decision**: Fit LOF with `novelty=True` on a stratified sample of 50,000–100,000 benign training rows, and score incoming traffic in batches.
- **Justification**: Retains local density sensitivity while keeping inference latency well below the 100ms budget.

## Decision 5: Explainability with TreeExplainer & Human-Readable Alert Reasons
- **Context**: Alert fatigue occurs when SOC analysts cannot trust unexplained raw numerical scores.
- **Decision**: Integrate SHAP `TreeExplainer` on gradient-boosted trees and format top contributors into concise text (e.g., `destination_port=22 raises score; flow_duration=120 raises score`).
- **Justification**: Gives SOC analysts immediate context to triage or dismiss alerts within seconds.

## Decision 6: Consolidated Artifact Bundle (`sentinelflow_v1.joblib`)
- **Context**: Deploying decoupled preprocessor pipelines, classifiers, and unsupervised detector arrays risks pipeline skew and serving mismatches.
- **Decision**: Package the preprocessing pipeline, classifier, class metadata, feature names list, three anomaly detectors, reference validation score distributions, and decision thresholds into one unified, versioned joblib bundle.
- **Justification**: Guarantees atomic loading at API startup, zero serving drift, and instant rollback capability.
