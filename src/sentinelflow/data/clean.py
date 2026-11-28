"""SentinelFlow Data Cleaning and Ingestion Module."""

import glob
import logging
from pathlib import Path
from typing import Dict, Optional, Tuple, Union

import numpy as np
import pandas as pd

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

LABEL_MAP = {
    'BENIGN': 'Benign',
    'DDoS': 'DDoS',
    'PortScan': 'PortScan',
    'Bot': 'Botnet',
    'FTP-Patator': 'BruteForce',
    'SSH-Patator': 'BruteForce',
    'DoS Hulk': 'DoS',
    'DoS GoldenEye': 'DoS',
    'DoS slowloris': 'DoS',
    'DoS Slowhttptest': 'DoS',
    'Infiltration': 'Other',
    'Heartbleed': 'Other',
}


def clean_dataframe(df_raw: pd.DataFrame) -> Tuple[pd.DataFrame, Dict[str, int]]:
    """Clean a raw flow DataFrame according to SentinelFlow specifications.

    Performs column normalization, NaN/Inf cleanup, deduplication,
    label canonicalization, and float32 downcasting.
    """
    df = df_raw.copy()
    log: Dict[str, int] = {'raw_rows': len(df)}

    # 1. Normalize column names: strip spaces, lowercase, replace non-alphanumeric with '_'
    df.columns = (
        df.columns.astype(str)
        .str.strip()
        .str.lower()
        .str.replace(r'[^a-z0-9]+', '_', regex=True)
        .str.strip('_')
    )

    # 2. Handle missing and infinite rate/metric values
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    log['after_dropna'] = len(df)

    # 3. Deduplicate exact duplicate flow entries
    df = df.drop_duplicates()
    log['after_dedupe'] = len(df)

    # 4. Standardize labels
    if 'label' not in df.columns:
        raise ValueError("Missing 'label' column in raw dataset")

    df['label'] = df['label'].astype(str).str.strip()
    df['attack_group'] = df['label'].map(LABEL_MAP)

    # Handle Web Attack prefixes (which often have garbled UTF-8/Latin-1 encoding characters)
    web_attack_mask = df['label'].str.startswith('Web Attack')
    df.loc[web_attack_mask, 'attack_group'] = 'WebAttack'

    # Check that every label successfully mapped to an attack group
    unmapped = df[df['attack_group'].isna()]['label'].unique()
    if len(unmapped) > 0:
        raise AssertionError(f"Unmapped labels found: {unmapped}")

    # 5. Downcast 64-bit floats to float32 to conserve memory and match model expectations
    for col in df.select_dtypes('float64').columns:
        df[col] = df[col].astype('float32')

    # 6. Ensure unique flow_id exists
    if 'flow_id' not in df.columns:
        df.insert(0, 'flow_id', np.arange(len(df), dtype=np.int64))
    else:
        df['flow_id'] = np.arange(len(df), dtype=np.int64)

    return df, log


def load_clean(
    pattern_or_df: Union[str, pd.DataFrame] = 'data/raw/*.csv',
    output_parquet: Optional[str] = 'data/processed/flows.parquet',
    output_csv: Optional[str] = 'data/processed/flows.csv',
) -> Tuple[pd.DataFrame, Dict[str, int]]:
    """Load raw CSV files matching pattern, clean them, and save processed artifacts."""
    if isinstance(pattern_or_df, pd.DataFrame):
        df_raw = pattern_or_df
    else:
        files = sorted(glob.glob(pattern_or_df))
        if not files:
            raise FileNotFoundError(f"No files found matching pattern: {pattern_or_df}")
        logger.info(f"Loading {len(files)} files matching '{pattern_or_df}'...")
        frames = [pd.read_csv(p, low_memory=False, encoding='latin-1') for p in files]
        df_raw = pd.concat(frames, ignore_index=True)

    df_clean, log = clean_dataframe(df_raw)
    logger.info(
        f"Cleaned {log['raw_rows']} raw rows -> {log['after_dropna']} after dropna -> "
        f"{log['after_dedupe']} after dedupe."
    )

    if output_parquet:
        Path(output_parquet).parent.mkdir(parents=True, exist_ok=True)
        df_clean.to_parquet(output_parquet, index=False)
        logger.info(f"Saved cleaned parquet to {output_parquet}")

    if output_csv:
        Path(output_csv).parent.mkdir(parents=True, exist_ok=True)
        df_clean.to_csv(output_csv, index=False)
        logger.info(f"Saved cleaned CSV to {output_csv}")

    return df_clean, log


def generate_ddl(df: pd.DataFrame, table_name: str = 'flows') -> str:
    """Generate SQL CREATE TABLE DDL matching DataFrame dtypes."""
    cols = []
    for name, dtype in df.dtypes.items():
        if 'int' in str(dtype):
            sql_type = 'BIGINT'
        elif 'float' in str(dtype):
            sql_type = 'DOUBLE PRECISION'
        else:
            sql_type = 'TEXT'
        cols.append(f"    {name} {sql_type}")
    return f"CREATE TABLE IF NOT EXISTS {table_name} (\n" + ",\n".join(cols) + "\n);"
