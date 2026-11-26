# Control mapping

| Executive concern | What this repo does | Frameworks it supports |
|---|---|---|
| Can we reconstruct who did what across every cloud? | One normalised schema for CloudTrail, Azure Activity Log, GCP Audit Logs | NIST 800-53 AU-2, AU-3, AU-6; FFIEC; SOX ITGC |
| Can an insider or attacker erase the trail? | Object Lock / delete locks / retention in `terraform/`; hash-chained batches in `store.py`; D002 detects tampering | NIST AU-9, AU-11; FedRAMP AU-9; PCI 10.5 |
| Is any cloud silently not reporting? | `detect.coverage()` flags clouds quiet vs the newest event | NIST AU-5; SOC 2 CC7.2 |
| Are privileged and external identities watched? | D001, D003, D004, D006 | NIST AC-2, AC-6, IA-5; PCI 7, 8 |
| Can we prove retention to an examiner? | 7-year default retention variables | SOX, FFIEC, many bank policies |

This is a mapping aid, not a compliance attestation. Your auditors decide what satisfies a control.
