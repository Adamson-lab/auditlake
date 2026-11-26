-- id: D004
-- title: Long-lived credential created
-- severity: high
-- mitre: T1098.001
-- controls: NIST IA-5; CIS AWS 1.14; PCI 8.3
SELECT ts, cloud, actor, action, resource, source_ip, event_id FROM events
WHERE outcome='success' AND (
  (cloud='aws' AND action='CreateAccessKey')
  OR (cloud='gcp' AND action LIKE '%CreateServiceAccountKey')
);
