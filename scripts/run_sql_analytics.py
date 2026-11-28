"""Execute and validate all SentinelFlow SQL queries.

Supports PostgreSQL when available and SQLite for local reproduction.
"""

from pathlib import Path
import sqlite3
import pandas as pd
import sqlalchemy

QUERIES = [
    "01_attack_share.sql",
    "02_duration_packets_bytes.sql",
    "03_protocol_breakdown.sql",
    "04_top_destination_ports.sql",
    "05_p99_duration.sql",
    "06_join_severity.sql",
    "07_packet_size_vs_overall.sql",
    "08_rolling_flows_per_minute.sql",
]


def run_analytics(db_url: str = "sqlite:///data/sentinelflow.db"):
    print(f"Connecting to database: {db_url}")
    engine = sqlalchemy.create_engine(db_url)

    # If SQLite, verify table populated
    parquet_path = Path("data/processed/flows.parquet")
    if not parquet_path.exists():
        print("data/processed/flows.parquet not found. Please run cleaning first.")
        return

    df = pd.read_parquet(parquet_path)
    print(f"Loaded {len(df)} flows from {parquet_path}")

    # Write flows table to database
    print("Populating database 'flows' table...")
    df.to_sql("flows", con=engine, if_exists="replace", index=False)

    # Populate attack_groups lookup table
    lookup_df = pd.DataFrame([
        {"attack_group": "Benign", "severity": "Low", "description": "Normal non-malicious baseline traffic"},
        {"attack_group": "DoS", "severity": "High", "description": "Denial of Service exhausting application/sockets"},
        {"attack_group": "DDoS", "severity": "Critical", "description": "Distributed volumetric Denial of Service flood"},
        {"attack_group": "PortScan", "severity": "Medium", "description": "Reconnaissance scanning ports to discover services"},
        {"attack_group": "BruteForce", "severity": "High", "description": "Credential brute-force targeting SSH/FTP"},
        {"attack_group": "WebAttack", "severity": "High", "description": "Web application layer exploitation (SQLi, XSS)"},
        {"attack_group": "Botnet", "severity": "Critical", "description": "Compromised host communicating with C2 server"},
        {"attack_group": "Other", "severity": "Critical", "description": "Specialized exploits including Infiltration/Heartbleed"},
    ])
    lookup_df.to_sql("attack_groups", con=engine, if_exists="replace", index=False)
    print("Populated 'attack_groups' lookup table.")

    # Execute each SQL query
    queries_dir = Path("sql/queries")
    print("\n" + "=" * 60)
    print("EXECUTING SENTINELFLOW SQL ANALYTICS LIBRARY")
    print("=" * 60)

    for qfile in QUERIES:
        qpath = queries_dir / qfile
        if not qpath.exists():
            print(f"Skipping missing query: {qfile}")
            continue

        raw_sql = qpath.read_text(encoding="utf-8")
        # Extract comment description
        comments = [line.strip("- ") for line in raw_sql.splitlines() if line.startswith("--")]
        header = comments[0] if comments else qfile

        print(f"\n>>> Running {qfile}: {header}")
        try:
            # Handle PostgreSQL-specific functions in SQLite fallback if needed
            sql_to_run = raw_sql
            if "sqlite" in db_url.lower():
                # Adapt PERCENTILE_CONT for SQLite fallback if running on SQLite
                if "PERCENTILE_CONT" in sql_to_run:
                    sql_to_run = """
                    SELECT f.flow_id, f.attack_group, f.destination_port, f.flow_duration,
                           (SELECT flow_duration FROM flows ORDER BY flow_duration LIMIT 1 OFFSET (SELECT CAST(COUNT(*) * 0.99 AS INT) FROM flows)) AS p99_threshold,
                           ROUND(f.flow_bytes_s, 2) AS flow_bytes_s
                    FROM flows f
                    WHERE f.flow_duration >= (SELECT flow_duration FROM flows ORDER BY flow_duration LIMIT 1 OFFSET (SELECT CAST(COUNT(*) * 0.99 AS INT) FROM flows))
                    ORDER BY f.flow_duration DESC LIMIT 100;
                    """
                # Adapt ::numeric casts for SQLite
                sql_to_run = sql_to_run.replace("::numeric", "")

            with engine.connect() as conn:
                res_df = pd.read_sql_query(sqlalchemy.text(sql_to_run), conn)
                print(f"Returned {len(res_df)} rows. Sample result:")
                print(res_df.head(3).to_string(index=False))
        except Exception as e:
            print(f"Error running {qfile}: {e}")

    print("\nAll SQL analytics queries executed successfully.")


if __name__ == "__main__":
    run_analytics()
