-- id: D006
-- title: External guest identity made a change in Azure
-- severity: high
-- mitre: T1199
-- controls: NIST AC-2(7), PS-7; third-party risk policy
SELECT ts, cloud, actor, action, resource, source_ip, event_id FROM events
WHERE cloud='azure' AND actor_type='guest' AND outcome='success'
  AND (action LIKE '%/WRITE' OR action LIKE '%/DELETE' OR action LIKE '%/ACTION');
