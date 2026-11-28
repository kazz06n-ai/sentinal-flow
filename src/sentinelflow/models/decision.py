"""SentinelFlow Combined Decision Logic.

Implements the two-layer security decision engine:
1. Supervised classification with confidence thresholds -> known_attack.
2. Unsupervised multi-model anomaly scoring -> suspicious_unknown (novel/zero-day).
3. Normal traffic -> benign.
"""

from typing import Any, Dict
import numpy as np
import pandas as pd

from sentinelflow.explain.reasons import alert_reason, top_z_reasons


def compute_raw_anomaly_scores(xt_arr: np.ndarray, bundle: Dict[str, Any]):
    """Calculate raw anomaly scores from Isolation Forest, LOF, and Z-score."""
    iso = bundle['detectors']['iso']
    lof = bundle['detectors']['lof']
    mu = bundle['detectors']['mu']
    sd = bundle['detectors']['sd']

    # Higher score = more anomalous
    s_iso = -iso.score_samples(xt_arr)
    s_lof = -lof.score_samples(xt_arr)
    z = np.abs((xt_arr - mu) / sd)
    # Mean of the top 5 largest Z-score deviations
    k = min(5, z.shape[1])
    s_z = np.sort(z, axis=1)[:, -k:].mean(axis=1)

    return s_iso, s_lof, s_z, z


def compute_ensemble_score(raw_scores_tuple, refs_list) -> np.ndarray:
    """Normalize raw scores into percentiles against benign validation references and average."""
    s_iso, s_lof, s_z = raw_scores_tuple[:3]
    raw_list = [s_iso, s_lof, s_z]
    pcts = []
    for raw, ref in zip(raw_list, refs_list):
        n = len(ref)
        pct = np.searchsorted(ref, raw) / max(n, 1)
        pcts.append(pct)
    return np.mean(pcts, axis=0)


def explain_prediction(bundle: Dict[str, Any], xt_arr: np.ndarray, class_idx: int) -> str:
    """Generate SHAP explanation for predicted attack class."""
    if 'shap_explainer' in bundle and bundle['shap_explainer'] is not None:
        try:
            explainer = bundle['shap_explainer']
            shap_values = explainer.shap_values(xt_arr)
            # Adapt to single output vs list of multiclass arrays
            if isinstance(shap_values, list):
                sv = shap_values[class_idx][0]
            elif hasattr(shap_values, 'shape') and len(shap_values.shape) == 3:
                sv = shap_values[0, :, class_idx]
            else:
                sv = shap_values[0]
            return alert_reason(sv, bundle['feature_names'], xt_arr[0], k=3)
        except Exception:
            pass

    # Fallback to feature importance or Z-deviations if SHAP not in bundle
    top_z = top_z_reasons(bundle['feature_names'], np.abs((xt_arr[0] - bundle['detectors']['mu']) / bundle['detectors']['sd']), xt_arr[0], k=3)
    return f"Signature matches {bundle['classes'][class_idx]} ({top_z})"


def decide(bundle: Dict[str, Any], x: pd.DataFrame, conf_threshold: float = 0.8) -> Dict[str, Any]:
    """Execute the SentinelFlow combined decision logic on flow records."""
    pipeline = bundle['pipeline']
    classifier = bundle['classifier']
    classes = bundle['classes']
    threshold = bundle['threshold']
    feature_names = bundle['feature_names']

    # Ensure input DataFrame has expected features
    if isinstance(x, pd.Series):
        x = pd.DataFrame([x])
    xt = pipeline.transform(x)
    xt_arr = xt.to_numpy(dtype=np.float32) if isinstance(xt, pd.DataFrame) else np.asarray(xt, dtype=np.float32)

    # 1. Supervised prediction
    proba = classifier.predict_proba(xt_arr)[0]
    k = int(proba.argmax())
    predicted_class = classes[k]
    confidence = float(proba[k])

    # 2. Unsupervised anomaly scoring
    s_iso, s_lof, s_z, z_matrix = compute_raw_anomaly_scores(xt_arr, bundle)
    anomaly_score = float(compute_ensemble_score((s_iso, s_lof, s_z), bundle['detectors']['refs'])[0])

    # 3. Decision routing
    if predicted_class != 'Benign' and confidence >= conf_threshold:
        reason = explain_prediction(bundle, xt_arr, k)
        return {
            'label': 'known_attack',
            'class': predicted_class,
            'confidence': confidence,
            'anomaly_score': anomaly_score,
            'reason': reason,
        }

    if anomaly_score >= threshold:
        z_reasons = top_z_reasons(feature_names, z_matrix[0], xt_arr[0], k=3)
        return {
            'label': 'suspicious_unknown',
            'class': None,
            'confidence': confidence,
            'anomaly_score': anomaly_score,
            'reason': z_reasons,
        }

    return {
        'label': 'benign',
        'class': 'Benign',
        'confidence': confidence,
        'anomaly_score': anomaly_score,
        'reason': '',
    }
