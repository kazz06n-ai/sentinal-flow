"""SentinelFlow Explainability Layer: Translating SHAP values to analyst-readable reasons."""

from typing import Dict, List, Sequence
import numpy as np

# Human-friendly aliases for network flow attributes
FEATURE_ALIASES: Dict[str, str] = {
    'flow_duration': 'connection length (duration)',
    'destination_port': 'destination port',
    'total_fwd_packets': 'outbound packet count',
    'total_backward_packets': 'inbound packet count',
    'total_length_of_fwd_packets': 'outbound payload volume',
    'total_length_of_bwd_packets': 'inbound payload volume',
    'flow_bytes_s': 'data transfer rate (bytes/s)',
    'flow_packets_s': 'packet rate (pkts/s)',
    'fwd_packet_length_max': 'max outbound packet size',
    'bwd_packet_length_max': 'max inbound packet size',
    'syn_flag_count': 'SYN connection request flag',
    'fin_flag_count': 'FIN teardown flag',
    'rst_flag_count': 'RST abort flag',
    'psh_flag_count': 'PSH push buffer flag',
    'ack_flag_count': 'ACK acknowledgment flag',
    'init_win_bytes_forward': 'initial TCP window size (forward)',
    'init_win_bytes_backward': 'initial TCP window size (backward)',
}


def alert_reason(
    shap_row: Sequence[float],
    names: Sequence[str],
    x_row: Sequence[float],
    k: int = 3,
    use_aliases: bool = True,
) -> str:
    """Turn top-k SHAP attribution values into a human-readable SOC explanation string.

    Example output:
    'destination_port=22 raises score; connection length (duration)=142 lowers score'
    """
    shap_arr = np.asarray(shap_row, dtype=float)
    x_arr = np.asarray(x_row, dtype=float)
    if shap_arr.ndim > 1:
        shap_arr = shap_arr.flatten()
    if x_arr.ndim > 1:
        x_arr = x_arr.flatten()

    k = min(k, len(names), len(shap_arr))
    top_indices = np.argsort(-np.abs(shap_arr))[:k]

    parts = []
    for i in top_indices:
        raw_name = names[i]
        display_name = FEATURE_ALIASES.get(raw_name, raw_name) if use_aliases else raw_name
        direction = 'raises' if shap_arr[i] > 0 else 'lowers'
        val = x_arr[i] if i < len(x_arr) else 0.0
        parts.append(f"{display_name}={val:.3g} {direction} score")

    return '; '.join(parts)


def top_z_reasons(
    names: Sequence[str],
    z_row: Sequence[float],
    x_row: Sequence[float],
    k: int = 3,
    use_aliases: bool = True,
) -> str:
    """Format the highest Z-score deviations for an unsupervised anomaly alert.

    Example output:
    'flow_duration=1.2e+08 (+8.4σ from normal); destination_port=8088 (+5.2σ from normal)'
    """
    z_arr = np.asarray(z_row, dtype=float)
    x_arr = np.asarray(x_row, dtype=float)
    if z_arr.ndim > 1:
        z_arr = z_arr.flatten()
    if x_arr.ndim > 1:
        x_arr = x_arr.flatten()

    k = min(k, len(names), len(z_arr))
    top_indices = np.argsort(-z_arr)[:k]

    parts = []
    for i in top_indices:
        raw_name = names[i]
        display_name = FEATURE_ALIASES.get(raw_name, raw_name) if use_aliases else raw_name
        z_val = z_arr[i]
        x_val = x_arr[i] if i < len(x_arr) else 0.0
        parts.append(f"{display_name}={x_val:.3g} (+{z_val:.1f}σ from normal)")

    return '; '.join(parts)
