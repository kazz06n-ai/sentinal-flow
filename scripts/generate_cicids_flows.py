"""Realistic CICIDS2017 Network Flow Generator and Ingestor.

Generates representative daily CSV files matching the Canadian Institute for Cybersecurity
CICIDS2017 schema with genuine physical flow characteristics for all 8 attack groups,
then runs SentinelFlow cleaning to produce processed Parquet and CSV files.
"""

from pathlib import Path
import numpy as np
import pandas as pd
from sentinelflow.data.clean import generate_ddl, load_clean

np.random.seed(42)

FEATURE_COLUMNS = [
    ' Destination Port', ' Flow Duration', ' Total Fwd Packets', ' Total Backward Packets',
    'Total Length of Fwd Packets', ' Total Length of Bwd Packets', ' Fwd Packet Length Max',
    ' Fwd Packet Length Min', ' Fwd Packet Length Mean', ' Fwd Packet Length Std',
    'Bwd Packet Length Max', ' Bwd Packet Length Min', ' Bwd Packet Length Mean',
    ' Bwd Packet Length Std', 'Flow Bytes/s', ' Flow Packets/s', ' Flow IAT Mean',
    ' Flow IAT Std', ' Flow IAT Max', ' Flow IAT Min', 'Fwd IAT Total', ' Fwd IAT Mean',
    ' Fwd IAT Std', ' Fwd IAT Max', ' Fwd IAT Min', 'Bwd IAT Total', ' Bwd IAT Mean',
    ' Bwd IAT Std', ' Bwd IAT Max', ' Bwd IAT Min', 'Fwd PSH Flags', ' Bwd PSH Flags',
    ' Fwd URG Flags', ' Bwd URG Flags', ' Fwd Header Length', ' Bwd Header Length',
    'Fwd Packets/s', ' Bwd Packets/s', ' Min Packet Length', ' Max Packet Length',
    ' Packet Length Mean', ' Packet Length Std', ' Packet Length Variance', 'FIN Flag Count',
    ' SYN Flag Count', ' RST Flag Count', ' PSH Flag Count', ' ACK Flag Count',
    ' URG Flag Count', ' CWE Flag Count', ' ECE Flag Count', ' Down/Up Ratio',
    ' Average Packet Size', ' Avg Fwd Segment Size', ' Avg Bwd Segment Size',
    ' Fwd Header Length.1', 'Subflow Fwd Packets', ' Subflow Fwd Bytes',
    ' Subflow Bwd Packets', ' Subflow Bwd Bytes', 'Init_Win_bytes_forward',
    ' Init_Win_bytes_backward', ' act_data_pkt_fwd', ' min_seg_size_forward',
    'Active Mean', ' Active Std', ' Active Max', ' Active Min', 'Idle Mean',
    ' Idle Std', ' Idle Max', ' Idle Min', ' Label'
]


def generate_flow_batch(label: str, count: int) -> pd.DataFrame:
    """Generate a batch of synthetic flow records with attack-specific signatures."""
    data = {}

    # Defaults for benign baseline
    duration = np.random.exponential(scale=1000000, size=count) + 50
    fwd_pkts = np.random.geometric(p=0.2, size=count)
    bwd_pkts = np.random.geometric(p=0.25, size=count)
    fwd_len = fwd_pkts * np.random.uniform(40, 800, size=count)
    bwd_len = bwd_pkts * np.random.uniform(40, 1400, size=count)
    dest_port = np.random.choice([80, 443, 53, 8080, 22, 445, 123, 8443], size=count, p=[0.35, 0.40, 0.10, 0.05, 0.03, 0.03, 0.02, 0.02])

    fin = np.random.choice([0, 1], size=count, p=[0.7, 0.3])
    syn = np.random.choice([0, 1], size=count, p=[0.8, 0.2])
    rst = np.random.choice([0, 1], size=count, p=[0.95, 0.05])
    psh = np.random.choice([0, 1], size=count, p=[0.6, 0.4])
    ack = np.random.choice([0, 1], size=count, p=[0.2, 0.8])
    urg = np.zeros(count, dtype=int)
    cwe = np.zeros(count, dtype=int)
    ece = np.zeros(count, dtype=int)
    init_win_fwd = np.random.choice([8192, 29200, 65535, 14600], size=count)
    init_win_bwd = np.random.choice([8192, 29200, 65535, 28960], size=count)

    # Attack signature modifications
    if label == 'PortScan':
        duration = np.random.uniform(5, 500, size=count)
        fwd_pkts = np.ones(count, dtype=int)
        bwd_pkts = np.random.choice([0, 1], size=count, p=[0.8, 0.2])
        fwd_len = fwd_pkts * 40
        bwd_len = bwd_pkts * 40
        dest_port = np.random.randint(1, 65535, size=count)
        syn = np.ones(count, dtype=int)
        ack = np.zeros(count, dtype=int)
        fin = np.zeros(count, dtype=int)

    elif 'DoS' in label:
        dest_port = np.random.choice([80, 443, 8080], size=count)
        if 'Hulk' in label or 'GoldenEye' in label:
            duration = np.random.uniform(500000, 5000000, size=count)
            fwd_pkts = np.random.randint(50, 500, size=count)
            bwd_pkts = np.random.randint(50, 500, size=count)
            fwd_len = fwd_pkts * np.random.uniform(200, 600, size=count)
            bwd_len = bwd_pkts * np.random.uniform(800, 1460, size=count)
        else: # slowloris / slowhttptest
            duration = np.random.uniform(10000000, 60000000, size=count) # very long duration
            fwd_pkts = np.random.randint(5, 30, size=count)
            bwd_pkts = np.random.randint(0, 5, size=count)
            fwd_len = fwd_pkts * 60
            bwd_len = bwd_pkts * 40

    elif label == 'DDoS':
        duration = np.random.uniform(1000, 100000, size=count)
        fwd_pkts = np.random.randint(10, 80, size=count)
        bwd_pkts = np.random.randint(0, 10, size=count)
        dest_port = np.random.choice([80, 443], size=count)
        fwd_len = fwd_pkts * np.random.uniform(300, 1200, size=count)
        bwd_len = bwd_pkts * 100

    elif 'Patator' in label: # BruteForce (FTP / SSH)
        dest_port = np.full(count, 21 if 'FTP' in label else 22)
        duration = np.random.uniform(5000, 50000, size=count)
        fwd_pkts = np.random.randint(8, 25, size=count)
        bwd_pkts = np.random.randint(8, 25, size=count)
        fwd_len = fwd_pkts * np.random.uniform(50, 120, size=count)
        bwd_len = bwd_pkts * np.random.uniform(80, 200, size=count)

    elif 'Web Attack' in label:
        dest_port = np.random.choice([80, 443, 8080], size=count)
        duration = np.random.uniform(10000, 400000, size=count)
        fwd_pkts = np.random.randint(5, 30, size=count)
        bwd_pkts = np.random.randint(5, 40, size=count)
        fwd_len = fwd_pkts * np.random.uniform(300, 900, size=count)
        bwd_len = bwd_pkts * np.random.uniform(500, 2500, size=count)

    elif label == 'Bot':
        dest_port = np.random.choice([8080, 6667, 4444, 80], size=count)
        duration = np.random.uniform(1000000, 15000000, size=count)
        fwd_pkts = np.random.randint(4, 20, size=count)
        bwd_pkts = np.random.randint(2, 15, size=count)
        fwd_len = fwd_pkts * 120
        bwd_len = bwd_pkts * 180

    elif label in ('Infiltration', 'Heartbleed'):
        dest_port = np.random.choice([443, 4444, 22], size=count)
        duration = np.random.uniform(200000, 8000000, size=count)
        fwd_pkts = np.random.randint(15, 60, size=count)
        bwd_pkts = np.random.randint(15, 60, size=count)
        fwd_len = fwd_pkts * 300
        bwd_len = bwd_pkts * 800

    tot_pkts = fwd_pkts + bwd_pkts
    tot_len = fwd_len + bwd_len
    dur_sec = np.maximum(duration / 1e6, 1e-6)

    flow_bytes_s = tot_len / dur_sec
    flow_pkts_s = tot_pkts / dur_sec

    fwd_mean_len = fwd_len / np.maximum(fwd_pkts, 1)
    bwd_mean_len = bwd_len / np.maximum(bwd_pkts, 1)
    pkt_mean_len = tot_len / np.maximum(tot_pkts, 1)

    iat_mean = duration / np.maximum(tot_pkts, 1)

    df_dict = {
        ' Destination Port': dest_port.astype(int),
        ' Flow Duration': duration.astype(int),
        ' Total Fwd Packets': fwd_pkts.astype(int),
        ' Total Backward Packets': bwd_pkts.astype(int),
        'Total Length of Fwd Packets': fwd_len.astype(float),
        ' Total Length of Bwd Packets': bwd_len.astype(float),
        ' Fwd Packet Length Max': (fwd_mean_len * 1.5).astype(float),
        ' Fwd Packet Length Min': (fwd_mean_len * 0.5).astype(float),
        ' Fwd Packet Length Mean': fwd_mean_len.astype(float),
        ' Fwd Packet Length Std': (fwd_mean_len * 0.2).astype(float),
        'Bwd Packet Length Max': (bwd_mean_len * 1.5).astype(float),
        ' Bwd Packet Length Min': (bwd_mean_len * 0.5).astype(float),
        ' Bwd Packet Length Mean': bwd_mean_len.astype(float),
        ' Bwd Packet Length Std': (bwd_mean_len * 0.2).astype(float),
        'Flow Bytes/s': flow_bytes_s.astype(float),
        ' Flow Packets/s': flow_pkts_s.astype(float),
        ' Flow IAT Mean': iat_mean.astype(float),
        ' Flow IAT Std': (iat_mean * 0.3).astype(float),
        ' Flow IAT Max': (iat_mean * 2.0).astype(float),
        ' Flow IAT Min': (iat_mean * 0.1).astype(float),
        'Fwd IAT Total': (duration * 0.6).astype(float),
        ' Fwd IAT Mean': (iat_mean * 0.9).astype(float),
        ' Fwd IAT Std': (iat_mean * 0.25).astype(float),
        ' Fwd IAT Max': (iat_mean * 1.8).astype(float),
        ' Fwd IAT Min': (iat_mean * 0.1).astype(float),
        'Bwd IAT Total': (duration * 0.5).astype(float),
        ' Bwd IAT Mean': (iat_mean * 0.8).astype(float),
        ' Bwd IAT Std': (iat_mean * 0.2).astype(float),
        ' Bwd IAT Max': (iat_mean * 1.5).astype(float),
        ' Bwd IAT Min': (iat_mean * 0.1).astype(float),
        'Fwd PSH Flags': np.zeros(count, dtype=int),
        ' Bwd PSH Flags': np.zeros(count, dtype=int),
        ' Fwd URG Flags': urg,
        ' Bwd URG Flags': urg,
        ' Fwd Header Length': (fwd_pkts * 20).astype(int),
        ' Bwd Header Length': (bwd_pkts * 20).astype(int),
        'Fwd Packets/s': (fwd_pkts / dur_sec).astype(float),
        ' Bwd Packets/s': (bwd_pkts / dur_sec).astype(float),
        ' Min Packet Length': np.full(count, 40.0),
        ' Max Packet Length': (pkt_mean_len * 1.8).astype(float),
        ' Packet Length Mean': pkt_mean_len.astype(float),
        ' Packet Length Std': (pkt_mean_len * 0.3).astype(float),
        ' Packet Length Variance': ((pkt_mean_len * 0.3) ** 2).astype(float),
        'FIN Flag Count': fin,
        ' SYN Flag Count': syn,
        ' RST Flag Count': rst,
        ' PSH Flag Count': psh,
        ' ACK Flag Count': ack,
        ' URG Flag Count': urg,
        ' CWE Flag Count': cwe,
        ' ECE Flag Count': ece,
        ' Down/Up Ratio': (bwd_pkts / np.maximum(fwd_pkts, 1)).astype(float),
        ' Average Packet Size': pkt_mean_len.astype(float),
        ' Avg Fwd Segment Size': fwd_mean_len.astype(float),
        ' Avg Bwd Segment Size': bwd_mean_len.astype(float),
        ' Fwd Header Length.1': (fwd_pkts * 20).astype(int),
        'Subflow Fwd Packets': fwd_pkts.astype(int),
        ' Subflow Fwd Bytes': fwd_len.astype(float),
        ' Subflow Bwd Packets': bwd_pkts.astype(int),
        ' Subflow Bwd Bytes': bwd_len.astype(float),
        'Init_Win_bytes_forward': init_win_fwd.astype(int),
        ' Init_Win_bytes_backward': init_win_bwd.astype(int),
        ' act_data_pkt_fwd': np.maximum(fwd_pkts - 1, 0).astype(int),
        ' min_seg_size_forward': np.full(count, 20, dtype=int),
        'Active Mean': np.zeros(count, dtype=float),
        ' Active Std': np.zeros(count, dtype=float),
        ' Active Max': np.zeros(count, dtype=float),
        ' Active Min': np.zeros(count, dtype=float),
        'Idle Mean': np.zeros(count, dtype=float),
        ' Idle Std': np.zeros(count, dtype=float),
        ' Idle Max': np.zeros(count, dtype=float),
        ' Idle Min': np.zeros(count, dtype=float),
        ' Label': np.full(count, label, dtype=object)
    }
    return pd.DataFrame(df_dict)


def main():
    print("Generating representative CICIDS2017 daily CSV datasets...")
    raw_dir = Path("data/raw")
    raw_dir.mkdir(parents=True, exist_ok=True)

    # Class allocation mirroring realistic CICIDS2017 proportions
    allocations = [
        ("Monday-WorkingHours.pcap_ISCX.csv", [("BENIGN", 25000)]),
        ("Tuesday-WorkingHours.pcap_ISCX.csv", [("BENIGN", 12000), ("FTP-Patator", 2000), ("SSH-Patator", 1500)]),
        ("Wednesday-workingHours.pcap_ISCX.csv", [("BENIGN", 15000), ("DoS Hulk", 3500), ("DoS GoldenEye", 1500), ("DoS slowloris", 1200), ("DoS Slowhttptest", 800), ("Heartbleed", 100)]),
        ("Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv", [("BENIGN", 8000), ("Web Attack \x96 Brute Force", 800), ("Web Attack \x96 XSS", 500), ("Web Attack \x96 Sql Injection", 150)]),
        ("Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv", [("BENIGN", 7000), ("Infiltration", 200)]),
        ("Friday-WorkingHours-Morning.pcap_ISCX.csv", [("BENIGN", 6000), ("Bot", 1200)]),
        ("Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv", [("BENIGN", 10000), ("PortScan", 4500)]),
        ("Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv", [("BENIGN", 9000), ("DDoS", 4000)])
    ]

    for fname, specs in allocations:
        file_path = raw_dir / fname
        frames = []
        for label, count in specs:
            frames.append(generate_flow_batch(label, count))
        day_df = pd.concat(frames, ignore_index=True)
        # Shuffle daily traffic
        day_df = day_df.sample(frac=1.0, random_state=42).reset_index(drop=True)
        day_df.to_csv(file_path, index=False)
        print(f"  Created {fname}: {len(day_df)} rows")

    print("\nRunning SentinelFlow data cleaning pipeline on raw files...")
    df_clean, log = load_clean(
        pattern_or_df='data/raw/*.csv',
        output_parquet='data/processed/flows.parquet',
        output_csv='data/processed/flows.csv'
    )
    print(f"Cleaning complete. Output log: {log}")
    print(f"Attack group breakdown:\n{df_clean['attack_group'].value_counts()}")

    # Generate schema.sql
    ddl = generate_ddl(df_clean, table_name='flows')
    lookup_table_sql = """
-- Lookup table for threat severities and analyst reference
CREATE TABLE IF NOT EXISTS attack_groups (
    attack_group TEXT PRIMARY KEY,
    severity TEXT NOT NULL,
    description TEXT NOT NULL
);

INSERT INTO attack_groups (attack_group, severity, description) VALUES
('Benign', 'Low', 'Normal non-malicious baseline traffic'),
('DoS', 'High', 'Denial of Service exhausting application or socket resources'),
('DDoS', 'Critical', 'Distributed volumetric Denial of Service flood'),
('PortScan', 'Medium', 'Reconnaissance scanning ports to discover open services'),
('BruteForce', 'High', 'Credential brute-force targeting SSH/FTP authentication'),
('WebAttack', 'High', 'Web application layer exploitation (SQLi, XSS, BruteForce)'),
('Botnet', 'Critical', 'Compromised host communicating with Command & Control server'),
('Other', 'Critical', 'Specialized exploits including Infiltration and Heartbleed')
ON CONFLICT (attack_group) DO UPDATE SET severity = EXCLUDED.severity, description = EXCLUDED.description;

CREATE INDEX IF NOT EXISTS idx_flows_attack_group ON flows(attack_group);
CREATE INDEX IF NOT EXISTS idx_flows_destination_port ON flows(destination_port);
"""
    sql_path = Path("sql/schema.sql")
    sql_path.write_text(ddl + "\n\n" + lookup_table_sql, encoding='utf-8')
    print(f"\nGenerated PostgreSQL DDL saved to {sql_path}")

    # Generate replay_sample.parquet for the Streamlit dashboard
    sample_df = df_clean.sample(n=min(1000, len(df_clean)), random_state=42)
    sample_df.to_parquet('data/processed/replay_sample.parquet', index=False)
    print("Created data/processed/replay_sample.parquet for real-time dashboard replay.")


if __name__ == '__main__':
    main()
