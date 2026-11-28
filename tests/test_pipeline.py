"""Tests for SentinelFlow feature pipeline transformations."""

import numpy as np
import pandas as pd
from sentinelflow.features.pipeline import create_feature_pipeline


def test_pipeline_drops_constant_columns():
    df = pd.DataFrame({
        'flow_id': [0, 1, 2, 3],
        'destination_port': [80, 443, 80, 443],
        'flow_duration': [1000, 2000, 3000, 4000],
        'constant_flag': [0, 0, 0, 0],  # Constant
        'label': ['BENIGN', 'DDoS', 'BENIGN', 'DDoS'],
        'attack_group': ['Benign', 'DDoS', 'Benign', 'DDoS'],
    })

    pipeline = create_feature_pipeline()
    X_trans = pipeline.fit_transform(df)

    # constant_flag and meta columns should not be in transformed output
    assert 'constant_flag' not in X_trans.columns
    assert 'label' not in X_trans.columns
    assert 'flow_id' not in X_trans.columns
    assert 'attack_group' not in X_trans.columns
    assert 'destination_port' in X_trans.columns
    assert 'flow_duration' in X_trans.columns


def test_pipeline_no_nan_or_infinite_output():
    df = pd.DataFrame({
        'destination_port': [80, 443, 8080],
        'flow_duration': [0, 1000000, 50000],
        'total_fwd_packets': [1, 100, 5],
        'total_backward_packets': [0, 50, 2],
        'total_length_of_fwd_packets': [0.0, 15000.0, 400.0],
        'total_length_of_bwd_packets': [0.0, 25000.0, 800.0],
        'flow_bytes_s': [np.nan, 50000.0, 120.0],
    })

    pipeline = create_feature_pipeline()
    X_trans = pipeline.fit_transform(df)

    assert not np.isnan(X_trans.to_numpy()).any()
    assert not np.isinf(X_trans.to_numpy()).any()


def test_pipeline_preserves_column_order():
    train_df = pd.DataFrame({
        'destination_port': [80, 443],
        'flow_duration': [100, 200],
        'flow_bytes_s': [50.0, 60.0],
    })
    test_df = pd.DataFrame({
        'flow_bytes_s': [70.0],
        'destination_port': [22],
        'flow_duration': [300],
    })

    pipeline = create_feature_pipeline()
    pipeline.fit(train_df)
    train_order = list(pipeline.named_steps['filter_and_sanitize'].feature_order)

    test_trans = pipeline.transform(test_df)
    assert list(test_trans.columns) == train_order
