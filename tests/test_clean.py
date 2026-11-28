"""Tests for SentinelFlow data cleaning and ingestion."""

import numpy as np
import pandas as pd
import pytest
from sentinelflow.data.clean import clean_dataframe, generate_ddl


def test_clean_dataframe_removes_infinities_and_nans():
    raw_data = {
        ' Destination Port': [80, 443, 8080],
        ' Flow Duration': [1000, 2000, 3000],
        'Flow Bytes/s': [100.0, np.inf, 300.0],
        ' Flow Packets/s': [10.0, 20.0, -np.inf],
        ' Label': ['BENIGN', 'DDoS', 'BENIGN'],
    }
    df_raw = pd.DataFrame(raw_data)
    df_clean, log = clean_dataframe(df_raw)

    # Infinite rows should be dropped
    assert log['after_dropna'] == 1
    assert len(df_clean) == 1
    assert not np.isinf(df_clean['flow_bytes_s']).any()
    assert not np.isnan(df_clean['flow_bytes_s']).any()


def test_clean_dataframe_maps_canonical_labels():
    raw_data = {
        'destination_port': [80, 21, 22, 80, 8080],
        'flow_duration': [100, 200, 300, 400, 500],
        'label': [
            'BENIGN',
            'FTP-Patator',
            'SSH-Patator',
            'Web Attack \x96 SQL Injection',
            'Bot',
        ],
    }
    df_raw = pd.DataFrame(raw_data)
    df_clean, _ = clean_dataframe(df_raw)

    expected_groups = ['Benign', 'BruteForce', 'BruteForce', 'WebAttack', 'Botnet']
    assert list(df_clean['attack_group']) == expected_groups


def test_clean_dataframe_raises_on_unmapped_label():
    raw_data = {
        'destination_port': [80],
        'flow_duration': [100],
        'label': ['UNKNOWN_MALWARE_FAMILY_XYZ'],
    }
    df_raw = pd.DataFrame(raw_data)
    with pytest.raises(AssertionError, match="Unmapped labels found"):
        clean_dataframe(df_raw)


def test_generate_ddl():
    df = pd.DataFrame({
        'flow_id': [1, 2],
        'flow_duration': [100, 200],
        'flow_bytes_s': [12.5, 99.4],
        'label': ['Benign', 'DDoS'],
    })
    ddl = generate_ddl(df, 'flows')
    assert "CREATE TABLE IF NOT EXISTS flows" in ddl
    assert "flow_id BIGINT" in ddl
    assert "flow_bytes_s DOUBLE PRECISION" in ddl
    assert "label TEXT" in ddl
