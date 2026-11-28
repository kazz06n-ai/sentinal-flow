"""End-to-End smoke test for SentinelFlow."""

from pathlib import Path
import joblib
import pandas as pd
from sentinelflow.models.decision import decide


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
