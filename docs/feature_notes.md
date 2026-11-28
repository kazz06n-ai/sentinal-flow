# Feature Selection & Drop Candidates Notes

## Constant Columns (Zero Variance)
These features contain identical values across all flows in the dataset and provide zero discriminative signal:
- `fwd_psh_flags` (unique values: 1)
- `bwd_psh_flags` (unique values: 1)
- `fwd_urg_flags` (unique values: 1)
- `bwd_urg_flags` (unique values: 1)
- `min_packet_length` (unique values: 1)
- `urg_flag_count` (unique values: 1)
- `cwe_flag_count` (unique values: 1)
- `ece_flag_count` (unique values: 1)
- `min_seg_size_forward` (unique values: 1)
- `active_mean` (unique values: 1)
- `active_std` (unique values: 1)
- `active_max` (unique values: 1)
- `active_min` (unique values: 1)
- `idle_mean` (unique values: 1)
- `idle_std` (unique values: 1)
- `idle_max` (unique values: 1)
- `idle_min` (unique values: 1)

## Highly Collinear Feature Pairs (Pearson |r| > 0.95)
To prevent multicollinearity and tree redundancy, one feature from each collinear pair is flagged as a drop candidate:
| Feature A | Feature B (Drop Candidate) | Pearson Correlation |
| :--- | :--- | :--- |
| `fwd_packet_length_min` | `fwd_packet_length_mean` | 1.0000 |
| `fwd_packet_length_max` | `fwd_packet_length_std` | 1.0000 |
| `fwd_packet_length_min` | `fwd_packet_length_std` | 1.0000 |
| `fwd_packet_length_mean` | `fwd_packet_length_std` | 1.0000 |
| `bwd_packet_length_max` | `bwd_packet_length_min` | 1.0000 |
| `bwd_packet_length_max` | `bwd_packet_length_mean` | 1.0000 |
| `bwd_packet_length_min` | `bwd_packet_length_mean` | 1.0000 |
| `bwd_packet_length_max` | `bwd_packet_length_std` | 1.0000 |
| `bwd_packet_length_min` | `bwd_packet_length_std` | 1.0000 |
| `bwd_packet_length_mean` | `bwd_packet_length_std` | 1.0000 |
| `flow_iat_mean` | `flow_iat_max` | 1.0000 |
| `flow_iat_mean` | `flow_iat_min` | 1.0000 |
| `flow_iat_max` | `flow_iat_min` | 1.0000 |
| `flow_iat_std` | `fwd_iat_mean` | 1.0000 |
| `flow_iat_mean` | `fwd_iat_std` | 1.0000 |
| `flow_iat_max` | `fwd_iat_std` | 1.0000 |
| `flow_iat_min` | `fwd_iat_std` | 1.0000 |
| `flow_iat_std` | `fwd_iat_max` | 1.0000 |
| `fwd_iat_mean` | `fwd_iat_max` | 1.0000 |
| `flow_iat_mean` | `fwd_iat_min` | 1.0000 |
| `flow_iat_max` | `fwd_iat_min` | 1.0000 |
| `flow_iat_min` | `fwd_iat_min` | 1.0000 |
| `fwd_iat_std` | `fwd_iat_min` | 1.0000 |
| `fwd_iat_total` | `bwd_iat_total` | 1.0000 |
| `flow_iat_mean` | `bwd_iat_mean` | 1.0000 |

## Recommended Feature Pruning Policy
1. Automatically drop all zero-variance constant features in `ColumnFilterAndSanitizer`.
2. Keep base packet length and duration metrics, while dropping redundant total/subflow byte aliases.
3. Total recommended features retained for tree modeling: 21
