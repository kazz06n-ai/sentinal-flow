-- Q1: Attack group share of total traffic
-- Answers: What is the distribution and proportion of each traffic class in our logged network flows?
SELECT
    attack_group,
    COUNT(*) AS flow_count,
    ROUND(COUNT(*) * 100.0 / SUM(COUNT(*)) OVER (), 4) AS percentage_share
FROM flows
GROUP BY attack_group
ORDER BY flow_count DESC;
