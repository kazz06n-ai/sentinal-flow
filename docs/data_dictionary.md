# Data Dictionary

This data dictionary documents the network flow features processed by SentinelFlow from CICFlowMeter output.

| Column Name | SQL Type | Unit / Description | Plausible Range | Transform Notes |
| :--- | :--- | :--- | :--- | :--- |
| `flow_id` | BIGINT | Unique primary key identifying the bidirectional flow record | 0 to N-1 | System generated |
| `destination_port` | BIGINT | Destination TCP/UDP transport port | 0 to 65535 | Categorical / integer port |
| `flow_duration` | BIGINT | Total duration of the network flow in microseconds ($\mu s$) | 0 to $1.2 \times 10^8$ | Log1p transformed |
| `total_fwd_packets` | BIGINT | Total number of packets sent in forward direction | 1 to $10^5+$ | Log1p transformed |
| `total_backward_packets` | BIGINT | Total number of packets received in backward direction | 0 to $10^5+$ | Log1p transformed |
| `total_length_of_fwd_packets` | DOUBLE PRECISION | Total payload bytes transferred in forward direction | 0 to $10^8$ | Log1p transformed |
| `total_length_of_bwd_packets` | DOUBLE PRECISION | Total payload bytes transferred in backward direction | 0 to $10^8$ | Log1p transformed |
| `fwd_packet_length_max` | DOUBLE PRECISION | Maximum forward packet length in bytes | 0 to 65535 | Kept as float32 |
| `fwd_packet_length_min` | DOUBLE PRECISION | Minimum forward packet length in bytes | 0 to 65535 | Kept as float32 |
| `fwd_packet_length_mean` | DOUBLE PRECISION | Mean forward packet length in bytes | 0 to 65535 | Kept as float32 |
| `fwd_packet_length_std` | DOUBLE PRECISION | Standard deviation of forward packet length | 0 to 65535 | Kept as float32 |
| `bwd_packet_length_max` | DOUBLE PRECISION | Maximum backward packet length in bytes | 0 to 65535 | Kept as float32 |
| `bwd_packet_length_min` | DOUBLE PRECISION | Minimum backward packet length in bytes | 0 to 65535 | Kept as float32 |
| `bwd_packet_length_mean` | DOUBLE PRECISION | Mean backward packet length in bytes | 0 to 65535 | Kept as float32 |
| `bwd_packet_length_std` | DOUBLE PRECISION | Standard deviation of backward packet length | 0 to 65535 | Kept as float32 |
| `flow_bytes_s` | DOUBLE PRECISION | Transfer rate in bytes per second | 0 to $10^9$ | Cleaned for Inf/NaN, Log1p |
| `flow_packets_s` | DOUBLE PRECISION | Transfer rate in packets per second | 0 to $10^7$ | Cleaned for Inf/NaN, Log1p |
| `flow_iat_mean` | DOUBLE PRECISION | Mean inter-arrival time between packets ($\mu s$) | 0 to $1.2 \times 10^8$ | Log1p transformed |
| `flow_iat_std` | DOUBLE PRECISION | Standard deviation of packet inter-arrival time | 0 to $1.2 \times 10^8$ | Kept as float32 |
| `flow_iat_max` | DOUBLE PRECISION | Maximum packet inter-arrival time | 0 to $1.2 \times 10^8$ | Kept as float32 |
| `flow_iat_min` | DOUBLE PRECISION | Minimum packet inter-arrival time | 0 to $1.2 \times 10^8$ | Kept as float32 |
| `fwd_iat_total` | DOUBLE PRECISION | Total inter-arrival time in forward direction | 0 to $1.2 \times 10^8$ | Kept as float32 |
| `fwd_iat_mean` | DOUBLE PRECISION | Mean forward inter-arrival time | 0 to $1.2 \times 10^8$ | Kept as float32 |
| `fwd_iat_std` | DOUBLE PRECISION | Standard deviation of forward inter-arrival time | 0 to $1.2 \times 10^8$ | Kept as float32 |
| `fwd_iat_max` | DOUBLE PRECISION | Maximum forward inter-arrival time | 0 to $1.2 \times 10^8$ | Kept as float32 |
| `fwd_iat_min` | DOUBLE PRECISION | Minimum forward inter-arrival time | 0 to $1.2 \times 10^8$ | Kept as float32 |
| `bwd_iat_total` | DOUBLE PRECISION | Total inter-arrival time in backward direction | 0 to $1.2 \times 10^8$ | Kept as float32 |
| `bwd_iat_mean` | DOUBLE PRECISION | Mean backward inter-arrival time | 0 to $1.2 \times 10^8$ | Kept as float32 |
| `bwd_iat_std` | DOUBLE PRECISION | Standard deviation of backward inter-arrival time | 0 to $1.2 \times 10^8$ | Kept as float32 |
| `bwd_iat_max` | DOUBLE PRECISION | Maximum backward inter-arrival time | 0 to $1.2 \times 10^8$ | Kept as float32 |
| `bwd_iat_min` | DOUBLE PRECISION | Minimum backward inter-arrival time | 0 to $1.2 \times 10^8$ | Kept as float32 |
| `fwd_psh_flags` | BIGINT | Number of forward packets with PSH flag set | 0 or 1 | Binary indicator |
| `bwd_psh_flags` | BIGINT | Number of backward packets with PSH flag set | 0 or 1 | Binary indicator |
| `fwd_urg_flags` | BIGINT | Number of forward packets with URG flag set | 0 or 1 | Binary indicator |
| `bwd_urg_flags` | BIGINT | Number of backward packets with URG flag set | 0 or 1 | Binary indicator |
| `fwd_header_length` | BIGINT | Total bytes of forward packet headers | 0 to $10^6$ | Scaled / Kept |
| `bwd_header_length` | BIGINT | Total bytes of backward packet headers | 0 to $10^6$ | Scaled / Kept |
| `fwd_packets_s` | DOUBLE PRECISION | Forward packet transmission rate | 0 to $10^7$ | Log1p transformed |
| `bwd_packets_s` | DOUBLE PRECISION | Backward packet transmission rate | 0 to $10^7$ | Log1p transformed |
| `min_packet_length` | DOUBLE PRECISION | Minimum observed packet length in the flow | 0 to 65535 | Float32 |
| `max_packet_length` | DOUBLE PRECISION | Maximum observed packet length in the flow | 0 to 65535 | Float32 |
| `packet_length_mean` | DOUBLE PRECISION | Average packet length across both directions | 0 to 65535 | Float32 |
| `packet_length_std` | DOUBLE PRECISION | Standard deviation of packet lengths | 0 to 65535 | Float32 |
| `packet_length_variance` | DOUBLE PRECISION | Variance of packet lengths | $\ge 0$ | High correlation candidate |
| `fin_flag_count` | BIGINT | FIN flag count | 0 or 1 | Binary indicator |
| `syn_flag_count` | BIGINT | SYN flag count | 0 or 1 | Binary indicator (PortScan marker) |
| `rst_flag_count` | BIGINT | RST flag count | 0 or 1 | Binary indicator |
| `psh_flag_count` | BIGINT | PSH flag count | 0 or 1 | Binary indicator |
| `ack_flag_count` | BIGINT | ACK flag count | 0 or 1 | Binary indicator |
| `urg_flag_count` | BIGINT | URG flag count | 0 or 1 | Binary indicator |
| `cwe_flag_count` | BIGINT | CWE flag count | 0 or 1 | Constant candidate (drop) |
| `ece_flag_count` | BIGINT | ECE flag count | 0 or 1 | Binary indicator |
| `down_up_ratio` | DOUBLE PRECISION | Download to upload traffic ratio | $\ge 0$ | Ratio |
| `average_packet_size` | DOUBLE PRECISION | Mean packet size across the flow | 0 to 65535 | Correlated with mean packet len |
| `init_win_bytes_forward` | BIGINT | Initial TCP window bytes in forward direction | 0 to 65535 | Key signature feature |
| `init_win_bytes_backward` | BIGINT | Initial TCP window bytes in backward direction | 0 to 65535 | Key signature feature |
| `act_data_pkt_fwd` | BIGINT | Count of forward packets carrying data payload | $\ge 0$ | Integer count |
| `min_seg_size_forward` | BIGINT | Minimum segment size in forward direction | 0 to 65535 | Transport segment parameter |
| `active_mean` | DOUBLE PRECISION | Mean active time before flow idle | 0 to $1.2 \times 10^8$ | Float32 |
| `idle_mean` | DOUBLE PRECISION | Mean idle time between bursts | 0 to $1.2 \times 10^8$ | Float32 |
| `label` | TEXT | Raw string label from dataset capture | String | Source label |
| `attack_group` | TEXT | Consolidated attack taxonomy group | String | ML multiclass target |
