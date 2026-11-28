-- Q8: Flows per time window with a 5-step rolling moving average
-- Answers: What is the trend of traffic flow ingestion rate over time, smoothed by a moving average window?
WITH indexed_flows AS (
    SELECT
        (flow_id / 100) AS time_window_id,
        COUNT(*) AS window_flow_count,
        SUM(total_length_of_fwd_packets + total_length_of_bwd_packets) AS window_bytes
    FROM flows
    GROUP BY (flow_id / 100)
)
SELECT
    time_window_id,
    window_flow_count,
    ROUND(AVG(window_flow_count) OVER (
        ORDER BY time_window_id
        ROWS BETWEEN 4 PRECEDING AND CURRENT ROW
    )::numeric, 2) AS rolling_avg_flows,
    ROUND(window_bytes::numeric, 0) AS total_bytes
FROM indexed_flows
ORDER BY time_window_id
LIMIT 100;
