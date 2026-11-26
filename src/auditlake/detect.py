"""Detections are plain .sql files under detections/ with a metadata header.
Security engineers, auditors and exec sponsors can all read them."""
import glob
import os
from datetime import datetime

DEFAULT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "detections")
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def load_rules(directory=DEFAULT_DIR):
    rules = []
    for path in sorted(glob.glob(os.path.join(directory, "*.sql"))):
        meta, body = {}, []
        for line in open(path, encoding="utf-8"):
            if line.startswith("-- ") and ":" in line and not body:
                k, v = line[3:].split(":", 1)
                meta[k.strip()] = v.strip()
            else:
                body.append(line)
        meta["sql"] = "".join(body).strip().rstrip(";")
        rules.append(meta)
    return rules


def run_detections(conn, directory=DEFAULT_DIR):
    findings = []
    for rule in load_rules(directory):
        for row in conn.execute(rule["sql"]).fetchall():
            f = dict(row)
            f.update(rule_id=rule["id"], title=rule["title"], severity=rule["severity"],
                     mitre=rule.get("mitre", ""), controls=rule.get("controls", ""))
            findings.append(f)
    findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["ts"]))
    return findings


def coverage(conn, threshold_hours=6.0):
    """Per cloud: last event seen and hours of silence vs the newest event in the lake.
    A silent cloud is the single most important audit-lake health signal."""
    rows = conn.execute("SELECT cloud, COUNT(*) n, MAX(ts) last_ts FROM events GROUP BY cloud").fetchall()
    if not rows:
        return []
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    ref = max(datetime.strptime(r["last_ts"], fmt) for r in rows)
    out = []
    for r in rows:
        gap = (ref - datetime.strptime(r["last_ts"], fmt)).total_seconds() / 3600
        out.append({"cloud": r["cloud"], "events": r["n"], "last_event": r["last_ts"],
                    "silent_hours": round(gap, 1), "status": "GAP" if gap > threshold_hours else "OK"})
    return sorted(out, key=lambda c: c["cloud"])
