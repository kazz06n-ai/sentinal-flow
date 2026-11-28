-- Q4: Top three destination ports per attack group
-- Answers: Which destination ports does each attack group hit most frequently? (Window function ranking)
SELECT
    attack_group,
    destination_port,
    flow_count,
    port_rank
FROM (
    SELECT
        attack_group,
        destination_port,
        COUNT(*) AS flow_count,
        ROW_NUMBER() OVER (PARTITION BY attack_group ORDER BY COUNT(*) DESC) AS port_rank
    FROM flows
    GROUP BY attack_group, destination_port
) ranked_ports
WHERE port_rank <= 3
ORDER BY attack_group, port_rank;
