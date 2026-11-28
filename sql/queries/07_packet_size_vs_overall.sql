-- Q7: Each group's average packet size compared with the overall average
-- Answers: How does each attack family's packet payload geometry compare relative to network-wide baseline traffic?
SELECT
    attack_group,
    ROUND(AVG(packet_length_mean)::numeric, 2) AS group_avg_packet_size,
    ROUND(AVG(AVG(packet_length_mean)) OVER ()::numeric, 2) AS network_overall_avg_packet_size,
    ROUND((AVG(packet_length_mean) - AVG(AVG(packet_length_mean)) OVER ())::numeric, 2) AS diff_from_overall,
    ROUND((AVG(packet_length_mean) * 100.0 / NULLIF(AVG(AVG(packet_length_mean)) OVER (), 0))::numeric, 1) AS pct_of_overall
FROM flows
GROUP BY attack_group
ORDER BY group_avg_packet_size DESC;
