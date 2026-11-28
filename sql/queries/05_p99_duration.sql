-- Q5: Flows with duration above the 99th percentile
-- Answers: Which flows exhibit extreme, long-lived persistence indicative of C2 beacons or slowloris DoS?
WITH duration_percentile AS (
    SELECT PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY flow_duration) AS p99_duration
    FROM flows
)
SELECT
    f.flow_id,
    f.attack_group,
    f.destination_port,
    f.flow_duration,
    ROUND(p.p99_duration::numeric, 2) AS p99_threshold,
    ROUND(f.flow_bytes_s::numeric, 2) AS flow_bytes_s
FROM flows f
CROSS JOIN duration_percentile p
WHERE f.flow_duration >= p.p99_duration
ORDER BY f.flow_duration DESC
LIMIT 100;
