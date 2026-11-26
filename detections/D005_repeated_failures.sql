-- id: D005
-- title: Burst of failed actions by one identity (10-minute window)
-- severity: medium
-- mitre: T1110
-- controls: NIST AC-7, SI-4; FFIEC Threat Detection
SELECT MIN(ts) AS ts, cloud, actor, 'REPEATED_FAILURES' AS action,
       COUNT(*) || ' failures in 10 min' AS resource, MIN(source_ip) AS source_ip, '' AS event_id
FROM events WHERE outcome='failure'
GROUP BY cloud, actor, substr(ts,1,15)
HAVING COUNT(*) >= 5;
