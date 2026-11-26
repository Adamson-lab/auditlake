# Architecture

```mermaid
flowchart TD
  A[AWS CloudTrail org trail] --> A2[S3 archive: Object Lock]
  B[Azure Activity Log] --> B2[Storage account: delete lock]
  C[GCP Cloud Audit Logs] --> C2[GCS bucket: retention]
  A2 --> N[Normalizer: one schema]
  B2 --> N
  C2 --> N
  N --> L[(Lake: hash-chained batches)]
  L --> D[Detections: SQL files]
  L --> V[Coverage + integrity checks]
  D --> R[Executive HTML report]
  V --> R
```

## Demo vs production
| Piece | Demo (this repo, runs anywhere) | Production swap |
|---|---|---|
| Lake | SQLite file | S3 + Athena, BigQuery, Synapse or a SIEM |
| Transport | Files on disk | Terraform in `terraform/` ships logs to locked buckets; a scheduled job calls `auditlake ingest` |
| Detections | SQL against SQLite | Same SQL, minor dialect edits for Athena/BigQuery |
| Scale | Hundreds of thousands of events | Tens of billions: partition by day, keep normalizer logic |

## Add a detection
Drop `detections/D007_name.sql` with the header (`id, title, severity, mitre, controls`) and a SELECT returning
`ts, cloud, actor, action, resource, source_ip, event_id`. Add a test. Done.
