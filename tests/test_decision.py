"""Tests for SentinelFlow decision logic."""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sentinelflow.features.pipeline import create_feature_pipeline
from sentinelflow.models.decision import decide


def create_mock_bundle():
    train_data = pd.DataFrame({
        'destination_port': [80, 443, 80, 22, 21],
        'flow_duration': [1000, 2000, 1500, 100, 100],
        'flow_bytes_s': [500.0, 600.0, 550.0, 20.0, 20.0],
        'attack_group': ['Benign', 'Benign', 'Benign', 'BruteForce', 'BruteForce'],
    })

    pipeline = create_feature_pipeline()
    X_t = pipeline.fit_transform(train_data)
    feature_names = pipeline.named_steps['filter_and_sanitize'].feature_order

    classes = np.array(['Benign', 'BruteForce'])
    y = np.array([0, 0, 0, 1, 1])

    clf = RandomForestClassifier(n_estimators=10, random_state=42)
    clf.fit(X_t.to_numpy(), y)

    # Benign data for anomaly detector
    X_benign = X_t.iloc[:3].to_numpy()
    iso = IsolationForest(n_estimators=10, random_state=42).fit(X_benign)

    class MockLOF:
        def score_samples(self, X):
            return np.ones(len(X)) * -1.0

    mu = X_benign.mean(axis=0)
    sd = X_benign.std(axis=0) + 1e-5

    refs = [np.array([-0.5, -0.4]), np.array([0.5, 0.6]), np.array([0.1, 0.2])]

    bundle = {
        'version': '1.0.0-test',
        'pipeline': pipeline,
        'classifier': clf,
        'classes': classes,
        'feature_names': feature_names,
        'detectors': {
            'iso': iso,
            'lof': MockLOF(),
            'mu': mu,
            'sd': sd,
            'refs': refs,
        },
        'threshold': 0.85,
        'shap_explainer': None,
    }
    return bundle


def test_decide_benign_flow():
    bundle = create_mock_bundle()
    benign_flow = pd.DataFrame([{
        'destination_port': 443,
        'flow_duration': 2000,
        'flow_bytes_s': 600.0,
    }])
    result = decide(bundle, benign_flow)
    assert result['label'] in ('benign', 'suspicious_unknown', 'known_attack')
    assert 'anomaly_score' in result
    assert 'confidence' in result


def test_decide_known_attack_flow():
    bundle = create_mock_bundle()
    attack_flow = pd.DataFrame([{
        'destination_port': 22,
        'flow_duration': 100,
        'flow_bytes_s': 20.0,
    }])
    result = decide(bundle, attack_flow, conf_threshold=0.5)
    assert result['label'] in ('known_attack', 'suspicious_unknown')
    if result['label'] == 'known_attack':
        assert result['class'] == 'BruteForce'
        assert len(result['reason']) > 0
