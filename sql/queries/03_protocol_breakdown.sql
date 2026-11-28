-- Q3: Destination port and protocol breakdown per attack group
-- Answers: Which transport layers and target ports are most frequently associated with each attack family?
SELECT
    attack_group,
    destination_port,
    COUNT(*) AS flow_count,
    ROUND(COUNT(*) * 100.0 / SUM(COUNT(*)) OVER (PARTITION BY attack_group), 2) AS port_pct_within_group
FROM flows
GROUP BY attack_group, destination_port
HAVING COUNT(*) > 50
ORDER BY attack_group, flow_count DESC;
