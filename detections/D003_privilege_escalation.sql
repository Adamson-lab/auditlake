-- id: D003
-- title: IAM permissions granted or widened
-- severity: high
-- mitre: T1098
-- controls: NIST AC-2, AC-6; SOX Access Change; PCI 7.2
SELECT ts, cloud, actor, action, resource, source_ip, event_id FROM events
WHERE outcome='success' AND (
  (cloud='aws'   AND action IN ('AttachUserPolicy','AttachRolePolicy','PutUserPolicy','PutRolePolicy','CreatePolicyVersion'))
  OR (cloud='azure' AND action='MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE')
  OR (cloud='gcp'   AND action LIKE '%SetIamPolicy')
);
