# auditlake: multi-cloud audit log lake

**The question a CEO, CISO or regulator actually asks:** *"Across AWS, Azure and GCP, who did what, when, and can you prove nobody erased it?"*

`auditlake` answers it with one schema, tamper-evident storage, SQL detections, a logging-gap alarm and a one-page executive report.
Pure Python standard library. No installs, no cloud account needed to run the demo.

```mermaid
flowchart LR
  A[CloudTrail] --> N[Normalizer]
  B[Azure Activity Log] --> N
  C[GCP Audit Logs] --> N
  N --> L[(Hash-chained lake)]
  L --> D[6 SQL detections]
  L --> G[Coverage gap check]
  D --> R[Executive report]
  G --> R
```

## Run it in 30 seconds
```bash
git clone https://github.com/Adamson-lab/auditlake && cd auditlake
make demo          # generates logs, ingests, detects, writes out/report.html
make test          # 12 tests
```
The demo plants one intrusion that crosses all three clouds: failed logins, root console sign-in, new access key, admin policy,
CloudTrail `StopLogging`, an external Azure guest deleting the diagnostic setting (Azure then goes silent), a GCP IAM change, a new service
account key and the log sink deleted. The report flags all of it, flags **Azure as blind for 16.5 hours**, and verifies evidence integrity.

## Use it on real logs
```bash
export PYTHONPATH=src
python -m auditlake ingest aws   path/to/cloudtrail.json      # {"Records":[...]} or JSONL
python -m auditlake ingest azure path/to/azure_activity.json  # {"records":[...]} or JSONL
python -m auditlake ingest gcp   path/to/gcp_audit.jsonl
python -m auditlake detect          # exit code 2 on critical finding or logging gap (use in CI/cron)
python -m auditlake verify          # exit code 3 if history was tampered with
python -m auditlake report --out out/report.html
```
`terraform/aws|azure|gcp` provision the locked, retained log archives. **They are written to current provider docs but have not been applied by the author. Run `terraform validate` and `plan` and have your cloud team review before `apply`.**

## What's inside
| Path | Purpose |
|---|---|
| `src/auditlake/normalize.py` | Three native formats to one schema |
| `src/auditlake/store.py` | Lake + SHA-256 hash chain, `verify()` |
| `detections/*.sql` | Readable detections with MITRE and control mapping |
| `src/auditlake/detect.py` | Rule runner + silent-cloud coverage check |
| `src/auditlake/report.py` | Self-contained HTML executive report |
| `terraform/` | Org trail, Activity Log and org sink into locked storage |
| `docs/` | Architecture, production swap table, control mapping |

## Honest limits
Demo data is synthetic. SQLite is a demo lake; swap in Athena/BigQuery/Synapse or your SIEM at scale (see `docs/ARCHITECTURE.md`).
Detections are a starter set, not a replacement for a SIEM or SOC. Control mappings are aids, not attestations.
