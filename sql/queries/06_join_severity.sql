-- Q6: JOIN of flows with attack_groups listing highest-severity traffic first
-- Answers: What are the highest-risk alerts requiring immediate analyst investigation joined with severity metadata?
SELECT
    f.flow_id,
    f.attack_group,
    ag.severity,
    ag.description AS threat_description,
    f.destination_port,
    f.flow_duration,
    (f.total_fwd_packets + f.total_backward_packets) AS total_packets,
    (f.total_length_of_fwd_packets + f.total_length_of_bwd_packets) AS total_bytes
FROM flows f
JOIN attack_groups ag ON f.attack_group = ag.attack_group
WHERE ag.severity IN ('High', 'Critical')
ORDER BY
    CASE ag.severity
        WHEN 'Critical' THEN 1
        WHEN 'High' THEN 2
        WHEN 'Medium' THEN 3
        ELSE 4
    END,
    f.flow_duration DESC
LIMIT 100;
