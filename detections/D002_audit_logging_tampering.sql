-- id: D002
-- title: Audit logging disabled, deleted or redirected
-- severity: critical
-- mitre: T1562.008
-- controls: NIST AU-9, AU-5; SOX ITGC Logging; FedRAMP AU-9
SELECT ts, cloud, actor, action, resource, source_ip, event_id FROM events
WHERE outcome='success' AND (
  (cloud='aws'   AND action IN ('StopLogging','DeleteTrail','UpdateTrail','PutEventSelectors'))
  OR (cloud='azure' AND action IN ('MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE'))
  OR (cloud='gcp'   AND (action LIKE '%ConfigServiceV2.DeleteSink' OR action LIKE '%ConfigServiceV2.UpdateSink' OR action LIKE '%ConfigServiceV2.DeleteExclusion'))
);
