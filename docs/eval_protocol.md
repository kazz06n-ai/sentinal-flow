# Evaluation Protocol

## 1. Objective and Anti-Gaming Commitment

To maintain absolute scientific rigor and avoid metric manipulation on heavily imbalanced intrusion datasets, this protocol governs all training, tuning, and evaluation throughout the SentinelFlow project.

**Golden Rule**: The held-out test set is evaluated **exactly once** at the very end of development. No tuning, model selection, or feature tweaking is ever guided by test set metrics.

## 2. Primary Metric: Macro-F1

- Network traffic datasets are overwhelmingly dominated by `Benign` traffic (>80-90%).
- Traditional **Accuracy** is completely deceptive: predicting 100% Benign achieves >85% accuracy while completely missing attacks.
- **Weighted F1** is equally flawed because rare, highly dangerous classes (e.g., `Botnet`, `WebAttack`, `BruteForce`) have negligible weight.
- **Primary Yardstick**: **Macro-F1** (unweighted mean of F1 scores across all 8 classes):
  $$\text{Macro-F1} = \frac{1}{K} \sum_{k=1}^K F1_k$$

## 3. Secondary Metrics

1. **Per-Class Precision and Recall**: Reported for each attack family independently. No rare-class failure may be obscured.
2. **Benign False-Positive Rate (FPR)**:
   $$\text{Benign FPR} = \frac{\text{Benign flows misclassified as Attack}}{\text{Total Benign flows}}$$
   Target: $\le 1.0\%$ to prevent analyst alert fatigue in real SOC deployments.
3. **Normalized Confusion Matrix**: Inspecting exact cross-class leakage (e.g., DoS vs. DDoS, PortScan vs. Benign).
4. **Zero-Day Anomaly Detection Recall**: Recall on novel attack types strictly withheld from supervised training.
5. **Inference Latency**: Single-flow scoring latency must be $< 100\text{ ms}$ on commodity hardware.

## 4. Data Splitting Rules

- **Split Ratio**: 80% Train, 20% Held-out Test.
- **Stratification**: Exact preservation of class proportions across train and test partitions (`stratify=y`).
- **Isolation**: Split is generated once, saving immutable index sets (`train_indices.npy`, `test_indices.npy`).
- **Feature Pipeline Fitting**: All preprocessors, encoders, and scalers are fitted **only** on the training partition and applied identically to the test partition.
- **Cross-Validation**: 5-Fold Stratified Cross-Validation strictly inside the 80% training set for hyperparameter tuning.
