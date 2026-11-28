"""SentinelFlow Feature Pipeline and Transformations."""

from typing import List, Optional
import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

# Heavy-tailed network flow features that benefit from log1p transformation
DEFAULT_LOG1P_COLUMNS = [
    'flow_duration',
    'total_fwd_packets',
    'total_backward_packets',
    'total_length_of_fwd_packets',
    'total_length_of_bwd_packets',
    'flow_bytes_s',
    'flow_packets_s',
    'flow_iat_mean',
    'flow_iat_std',
    'flow_iat_max',
    'fwd_iat_total',
    'fwd_iat_mean',
    'bwd_iat_total',
    'bwd_iat_mean',
    'fwd_packets_s',
    'bwd_packets_s',
    'fwd_header_length',
    'bwd_header_length',
]

# Excluded meta columns that should never be fed into ML models
META_COLUMNS = {'flow_id', 'label', 'attack_group', 'timestamp', 'source_ip', 'destination_ip'}


class ColumnFilterAndSanitizer(BaseEstimator, TransformerMixin):
    """Drops constant columns, non-feature metadata columns, and enforces valid finite numbers."""

    def __init__(self, constant_cols: Optional[List[str]] = None, feature_order: Optional[List[str]] = None):
        self.constant_cols = list(constant_cols) if constant_cols else []
        self.feature_order = list(feature_order) if feature_order else []

    def fit(self, X: pd.DataFrame, y=None):
        if not isinstance(X, pd.DataFrame):
            X = pd.DataFrame(X)
        candidate_cols = [c for c in X.columns if c not in META_COLUMNS]

        # Identify constant columns where variance is 0 or unique values <= 1
        found_constants = []
        for c in candidate_cols:
            if c in self.constant_cols:
                found_constants.append(c)
            elif X[c].nunique(dropna=False) <= 1:
                found_constants.append(c)

        self.constant_cols_ = sorted(list(set(self.constant_cols + found_constants)))
        self.feature_order_ = [c for c in candidate_cols if c not in self.constant_cols_]
        self.feature_order = self.feature_order_
        self.is_fitted_ = True
        return self

    def __sklearn_is_fitted__(self):
        return hasattr(self, 'is_fitted_') and self.is_fitted_

    def transform(self, X: pd.DataFrame) -> pd.DataFrame:
        cols_order = getattr(self, 'feature_order_', self.feature_order)
        if not isinstance(X, pd.DataFrame):
            X = pd.DataFrame(X, columns=cols_order if cols_order else None)
        cols_to_use = [c for c in cols_order if c in X.columns]
        out = X[cols_to_use].copy()
        for col in cols_order:
            if col not in out.columns:
                out[col] = 0.0
        out = out[cols_order]
        out = out.replace([np.inf, -np.inf], np.nan).fillna(0.0)
        return out


class HeavyTailLogTransformer(BaseEstimator, TransformerMixin):
    """Applies log1p transformation to heavy-tailed non-negative flow features."""

    def __init__(self, log_columns: Optional[List[str]] = None):
        self.log_columns = log_columns or DEFAULT_LOG1P_COLUMNS

    def fit(self, X, y=None):
        self.is_fitted_ = True
        return self

    def __sklearn_is_fitted__(self):
        return hasattr(self, 'is_fitted_') and self.is_fitted_

    def transform(self, X):
        X_df = X.copy() if isinstance(X, pd.DataFrame) else pd.DataFrame(X)
        for col in self.log_columns:
            if col in X_df.columns:
                X_df[col] = np.log1p(np.clip(X_df[col].astype('float32'), a_min=0, a_max=None))
        return X_df


def create_feature_pipeline(
    constant_columns: Optional[List[str]] = None,
    with_scaling: bool = False,
) -> Pipeline:
    """Build the official SentinelFlow scikit-learn feature pipeline.

    Applies column filtering, zero-variance pruning, log1p transformation,
    and optional standard scaling for SVMs/linear models.
    """
    steps = [
        ('filter_and_sanitize', ColumnFilterAndSanitizer(constant_cols=constant_columns)),
        ('log1p_transform', HeavyTailLogTransformer()),
    ]
    if with_scaling:
        steps.append(('scaler', StandardScaler()))
    return Pipeline(steps)
