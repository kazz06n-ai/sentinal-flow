"""End-to-End smoke test for SentinelFlow."""

from pathlib import Path
import joblib
import pandas as pd
from sentinelflow.explain.threats import build_session_threat_report, get_threat_profile
from sentinelflow.models.decision import decide


def test_threat_report_generation():
    sample_alerts = [
        {
            'label': 'known_attack',
            'class': 'PortScan',
            'confidence': 0.99,
            'anomaly_score': 1.0,
            'reason': 'syn_flag_count=1 raises score',
            'triaged': 'Acknowledged',
        },
        {
            'label': 'suspicious_unknown',
            'class': None,
            'confidence': 0.55,
            'anomaly_score': 0.98,
            'reason': 'flow_duration=5e7 (+8.0σ from normal)',
            'triaged': 'Pending',
        },
    ]
    prof_scan = get_threat_profile(sample_alerts[0])
    prof_zd = get_threat_profile(sample_alerts[1])
    assert prof_scan['severity'] == 'Medium'
    assert 'Zero-Day' in prof_zd['title']

    report = build_session_threat_report(sample_alerts, total_flows=50, threshold=0.9623)
    assert '# SentinelFlow Session Threat Report' in report
    assert 'PortScan' in report
    assert 'Zero-Day' in report
    assert 'Recommended SOC Actions' in report


def test_bundle_smoke():
    bundle_path = Path("models/sentinelflow_v1.joblib")
    assert bundle_path.exists(), "Model bundle must exist on disk"

    bundle = joblib.load(bundle_path)
    assert 'pipeline' in bundle
    assert 'classifier' in bundle
    assert 'classes' in bundle
    assert 'feature_names' in bundle
    assert 'detectors' in bundle
    assert 'threshold' in bundle

    # Test scoring a real sample flow from replay_sample
    sample_path = Path("data/processed/replay_sample.parquet")
    assert sample_path.exists(), "Replay sample must exist"
    df_sample = pd.read_parquet(sample_path)
    sample_flow = df_sample.iloc[[0]]

    result = decide(bundle, sample_flow)
    assert result['label'] in ('benign', 'known_attack', 'suspicious_unknown')
    assert 0.0 <= result['confidence'] <= 1.0
    assert 0.0 <= result['anomaly_score'] <= 1.0
    assert isinstance(result['reason'], str)
