-- id: D001
-- title: Root account used to sign in to the AWS console
-- severity: critical
-- mitre: T1078.004
-- controls: NIST AC-6, AU-6; FFIEC Access Mgmt; CIS AWS 1.7
SELECT ts, cloud, actor, action, resource, source_ip, event_id FROM events
WHERE cloud='aws' AND action='ConsoleLogin' AND actor_type='root' AND outcome='success';
