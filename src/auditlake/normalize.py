"""Normalise CloudTrail, Azure Activity Log and GCP Cloud Audit Log records
into ONE schema so a single query answers 'who did what, where, when'."""
import hashlib
import json
import re
from datetime import datetime, timezone

FIELDS = ["event_id", "ts", "cloud", "actor", "actor_type", "source_ip",
          "action", "service", "resource", "region", "outcome"]


def to_utc(value):
    """Any ISO-8601 timestamp (incl. nanosecond GCP ones) -> 2026-11-20T10:23:45Z."""
    s = str(value).strip().replace("Z", "+00:00")
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fallback_id(*parts):
    return hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()


def norm_aws(rec):
    ui = rec.get("userIdentity") or {}
    utype = ui.get("type", "Unknown")
    if utype == "Root":
        actor, atype = "root", "root"
    elif utype == "IAMUser":
        actor, atype = ui.get("userName", "unknown"), "user"
    elif utype == "AssumedRole":
        actor, atype = ui.get("arn", "unknown"), "role"
    else:
        actor, atype = ui.get("arn") or ui.get("principalId", "unknown"), utype.lower()
    failed = bool(rec.get("errorCode")) or \
        (rec.get("responseElements") or {}).get("ConsoleLogin") == "Failure"
    src = rec.get("eventSource", "")
    return {
        "event_id": rec.get("eventID") or _fallback_id(rec.get("eventTime"), rec.get("eventName")),
        "ts": to_utc(rec["eventTime"]), "cloud": "aws", "actor": actor, "actor_type": atype,
        "source_ip": rec.get("sourceIPAddress", ""), "action": rec.get("eventName", ""),
        "service": src.split(".")[0], "resource": json.dumps(rec.get("requestParameters") or {}, sort_keys=True)[:200],
        "region": rec.get("awsRegion", ""), "outcome": "failure" if failed else "success",
    }


def norm_azure(rec):
    claims = (rec.get("identity") or {}).get("claims") or {}
    actor = claims.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn") \
        or claims.get("appid") or "unknown"
    op = (rec.get("operationName") or "").upper()
    result = (rec.get("resultType") or "").lower()
    outcome = "failure" if ("fail" in result or "denied" in result) else "success"
    return {
        "event_id": rec.get("eventDataId") or _fallback_id(rec.get("correlationId"), op, rec.get("time")),
        "ts": to_utc(rec["time"]), "cloud": "azure", "actor": actor,
        "actor_type": "guest" if "#EXT#" in actor.upper() else ("service_principal" if "@" not in actor else "user"),
        "source_ip": rec.get("callerIpAddress", ""), "action": op,
        "service": op.split("/")[0], "resource": rec.get("resourceId", ""),
        "region": rec.get("location", ""), "outcome": outcome,
    }


def norm_gcp(rec):
    p = rec.get("protoPayload") or {}
    actor = (p.get("authenticationInfo") or {}).get("principalEmail", "unknown")
    code = (p.get("status") or {}).get("code", 0)
    labels = (rec.get("resource") or {}).get("labels") or {}
    return {
        "event_id": rec.get("insertId") or _fallback_id(rec.get("timestamp"), p.get("methodName")),
        "ts": to_utc(rec["timestamp"]), "cloud": "gcp", "actor": actor,
        "actor_type": "service_account" if actor.endswith("gserviceaccount.com") else "user",
        "source_ip": (p.get("requestMetadata") or {}).get("callerIp", ""),
        "action": p.get("methodName", ""), "service": p.get("serviceName", ""),
        "resource": p.get("resourceName", ""), "region": labels.get("location", ""),
        "outcome": "success" if code in (0, None) else "failure",
    }


NORMALIZERS = {"aws": norm_aws, "azure": norm_azure, "gcp": norm_gcp}


def load_records(path):
    """Accepts JSONL, a JSON list, {"Records": [...]} (CloudTrail) or {"records": [...]} (Azure)."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read().strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    if isinstance(data, dict):
        data = data.get("Records") or data.get("records") or [data]
    return data


def normalize_file(cloud, path):
    fn = NORMALIZERS[cloud]
    return [fn(r) for r in load_records(path)]
