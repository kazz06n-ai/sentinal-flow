"""Threat Intelligence Profiles and Session Threat Report Generator."""

from datetime import datetime
from typing import Any, Dict, List

THREAT_PROFILES: Dict[str, Dict[str, Any]] = {
    "DDoS": {
        "title": "Distributed Denial of Service (DDoS)",
        "severity": "Critical",
        "mitre_tactic": "Impact (T1498 / T1499)",
        "summary": (
            "Coordinated multi-source volumetric or connection-exhaustion flood aimed at "
            "overwhelming web/application servers and saturating network bandwidth."
        ),
        "flow_indicators": (
            "High flow duration (~35.0s avg in corpus) or bursty packet floods targeting "
            "HTTP/HTTPS ports (80, 443, 8080) with asymmetric forward-to-backward packet ratios."
        ),
        "mitigation": [
            "Enable upstream rate-limiting / SYN cookies and scrubbing rules on edge routers.",
            "Block or challenge offending source ASN/IP ranges at the WAF or perimeter firewall.",
            "Verify load-balancer connection-pool health and auto-scaling thresholds.",
        ],
    },
    "DoS": {
        "title": "Denial of Service (DoS — Hulk / GoldenEye / Slowloris)",
        "severity": "High",
        "mitre_tactic": "Impact (T1499)",
        "summary": (
            "Single-source resource exhaustion attack combining high-rate HTTP request floods "
            "(Hulk, GoldenEye) and low-and-slow socket-holding variants (Slowloris, Slowhttptest)."
        ),
        "flow_indicators": (
            "Extremely high average packet counts (~401 pkts/flow) and byte volumes (~303.7 KB/flow) "
            "for flood variants, or prolonged durations (>10s) with minimal payload for Slowloris on ports 80/443/8080."
        ),
        "mitigation": [
            "Enforce strict HTTP request timeouts and minimum inbound data-rate limits to defeat Slowloris.",
            "Apply per-IP concurrent connection caps and rate-limit rules on ports 80, 443, and 8080.",
            "Inspect web server worker/thread pool saturation.",
        ],
    },
    "PortScan": {
        "title": "Network Reconnaissance / Port Scan",
        "severity": "Medium",
        "mitre_tactic": "Discovery (T1046)",
        "summary": (
            "Automated probing across ephemeral and well-known TCP/UDP ports to map active hosts, "
            "open services, and firewall rules prior to exploitation."
        ),
        "flow_indicators": (
            "Ultra-short flow durations (~249 us avg), 1-2 packets per flow (~40B mean packet length), "
            "SYN flag set with zero FIN/ACK completion across widely dispersed destination ports."
        ),
        "mitigation": [
            "Correlate source IP across all scanned destination ports to confirm single-scanner sweep.",
            "Temporarily quarantine or rate-limit the scanning source IP at the perimeter.",
            "Audit exposed services on any ports that returned SYN-ACK responses.",
        ],
    },
    "BruteForce": {
        "title": "Credential Brute-Force (FTP / SSH Patator)",
        "severity": "High",
        "mitre_tactic": "Credential Access (T1110)",
        "summary": (
            "Repeated automated authentication attempts against SSH (port 22) and FTP (port 21) "
            "services using dictionary or credential-stuffing lists."
        ),
        "flow_indicators": (
            "Short, uniform bidirectional bursts (~27.6 ms avg, ~32 pkts/flow, ~112B avg packet size) "
            "concentrated exclusively on destination ports 21 and 22."
        ),
        "mitigation": [
            "Enforce fail2ban / account lockout policies and disable password-based SSH in favor of key auth.",
            "Review authentication logs (`/var/log/auth.log` or FTP logs) for any successful logins from the source.",
            "Restrict ports 21/22 to VPN or bastion host IP allowlists.",
        ],
    },
    "WebAttack": {
        "title": "Web Application Attack (SQLi / XSS / Web Brute-Force)",
        "severity": "High",
        "mitre_tactic": "Initial Access (T1190)",
        "summary": (
            "Application-layer exploitation targeting web servers via SQL Injection payloads, "
            "Cross-Site Scripting (XSS), or HTTP login brute-forcing."
        ),
        "flow_indicators": (
            "Large average packet sizes (~1,108.7B avg) and elevated payload volumes (~44.0 KB/flow) "
            "directed at web ports 80, 443, and 8080."
        ),
        "mitigation": [
            "Inspect WAF and web application access logs for malicious URI/body payloads.",
            "Enable OWASP Core Rule Set (CRS) blocking for SQLi and XSS signatures.",
            "Verify parameterized queries and output encoding on targeted endpoints.",
        ],
    },
    "Botnet": {
        "title": "Botnet Command & Control (C2)",
        "severity": "Critical",
        "mitre_tactic": "Command and Control (T1071 / T1573)",
        "summary": (
            "Compromised internal host maintaining persistent C2 check-in channels to external "
            "controllers over IRC/custom or HTTP ports."
        ),
        "flow_indicators": (
            "Long-lived periodic sessions (~8.0s avg duration, ~19.5 pkts/flow) targeting "
            "non-standard C2 ports (6667, 4444) alongside HTTP/8080."
        ),
        "mitigation": [
            "Isolate the internal source host from the network immediately to prevent lateral movement.",
            "Capture endpoint process telemetry (EDR) to identify the malicious binary owning the socket.",
            "Block destination C2 IPs/domains across DNS and perimeter firewalls.",
        ],
    },
    "Other": {
        "title": "Targeted Exploit / Infiltration & Heartbleed",
        "severity": "Critical",
        "mitre_tactic": "Exploitation / Exfiltration (T1190 / T1041)",
        "summary": (
            "High-impact specialized intrusions including OpenSSL Heartbleed memory disclosure "
            "and post-exploitation infiltration / data exfiltration tunnels."
        ),
        "flow_indicators": (
            "Sustained bidirectional sessions (~4.0s avg, ~73 pkts/flow, ~40.3 KB/flow) on "
            "ports 443, 4444, and 22."
        ),
        "mitigation": [
            "Patch vulnerable TLS/OpenSSL libraries immediately and rotate compromised TLS certificates/keys.",
            "Perform full forensic triage on the target host for persistence mechanisms or data exfiltration.",
            "Block unauthorized outbound tunnels on port 4444.",
        ],
    },
    "Zero-Day": {
        "title": "Suspicious Unknown Traffic (Zero-Day Anomaly)",
        "severity": "Unknown / High",
        "mitre_tactic": "Unclassified Novel Behaviour",
        "summary": (
            "Traffic that did not match any known supervised attack signature with >= 80% confidence, "
            "but exceeded the 99th-percentile unsupervised anomaly ensemble threshold (Isolation Forest + LOF + Z-Score)."
        ),
        "flow_indicators": (
            "Significant multi-sigma statistical deviations from learned benign baseline behaviour "
            "across flow duration, packet rate, or port/payload geometry."
        ),
        "mitigation": [
            "Review the top Z-score deviating features listed in the alert reason.",
            "Inspect full packet capture (PCAP) or endpoint logs for the involved host/port.",
            "If confirmed malicious, label the flow and retrain the supervised classifier to catalog the new signature.",
        ],
    },
}


def get_threat_profile(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Return the structured threat profile for a scored alert dict."""
    if alert.get("label") == "suspicious_unknown" or not alert.get("class"):
        return THREAT_PROFILES["Zero-Day"]
    return THREAT_PROFILES.get(alert["class"], THREAT_PROFILES["Zero-Day"])


def build_session_threat_report(alerts: List[Dict[str, Any]], total_flows: int, threshold: float) -> str:
    """Generate a detailed Markdown SOC Threat Report for the current dashboard session."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    known_count = sum(1 for a in alerts if a.get("label") == "known_attack")
    unknown_count = sum(1 for a in alerts if a.get("label") == "suspicious_unknown")
    ack_count = sum(1 for a in alerts if a.get("triaged") == "Acknowledged")
    fp_count = sum(1 for a in alerts if a.get("triaged") == "False Positive")

    lines = [
        "# SentinelFlow Session Threat Report",
        f"- **Generated**: {now}",
        f"- **Total Flows Monitored**: {total_flows:,}",
        f"- **Total Alerts Triggered**: {len(alerts):,} ({known_count} Known Attacks, {unknown_count} Zero-Day Anomalies)",
        f"- **Triage Status**: {ack_count} Acknowledged | {fp_count} Marked False Positive | {len(alerts) - ack_count - fp_count} Pending",
        f"- **Unsupervised Anomaly Threshold**: {threshold:.4f} (99th percentile benign baseline)",
        "",
        "## Threat Breakdown by Detected Category",
        "",
        "| Threat Category | Severity | Alerts | Avg Confidence | Avg Anomaly Score |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]

    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for a in alerts:
        key = a.get("class") or "Zero-Day"
        grouped.setdefault(key, []).append(a)

    for grp, items in sorted(grouped.items(), key=lambda kv: len(kv[1]), reverse=True):
        prof = THREAT_PROFILES.get(grp, THREAT_PROFILES["Zero-Day"])
        avg_conf = sum(x.get("confidence", 0.0) for x in items) / len(items)
        avg_anom = sum(x.get("anomaly_score", 0.0) for x in items) / len(items)
        lines.append(
            f"| **{grp}** | {prof['severity']} | {len(items)} | {avg_conf*100:.1f}% | {avg_anom:.3f} |"
        )

    lines.append("")
    lines.append("## Detailed Analysis & Recommended Mitigations")
    for grp, items in sorted(grouped.items(), key=lambda kv: len(kv[1]), reverse=True):
        prof = THREAT_PROFILES.get(grp, THREAT_PROFILES["Zero-Day"])
        lines.extend([
            f"### {prof['title']} ({len(items)} alerts)",
            f"- **Severity**: {prof['severity']} | **MITRE ATT&CK**: {prof['mitre_tactic']}",
            f"- **Description**: {prof['summary']}",
            f"- **Observed Flow Indicators**: {prof['flow_indicators']}",
            f"- **Sample Alert Reason**: `{items[-1].get('reason', 'N/A')}`",
            "- **Recommended SOC Actions**:",
        ])
        for step in prof["mitigation"]:
            lines.append(f"  - {step}")
        lines.append("")

    return "\n".join(lines)
