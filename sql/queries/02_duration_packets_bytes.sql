-- Q2: Average duration, packet count, and bytes transferred per attack group
-- Answers: How do network resource consumption profiles differ between benign traffic and various attack types?
SELECT
    attack_group,
    COUNT(*) AS total_flows,
    ROUND(AVG(flow_duration)::numeric, 2) AS avg_duration_us,
    ROUND(AVG(total_fwd_packets + total_backward_packets)::numeric, 2) AS avg_total_packets,
    ROUND(AVG(total_length_of_fwd_packets + total_length_of_bwd_packets)::numeric, 2) AS avg_total_bytes
FROM flows
GROUP BY attack_group
ORDER BY avg_total_bytes DESC;
