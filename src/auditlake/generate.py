"""Deterministic synthetic logs in the REAL native formats of all three clouds,
with one multi-cloud intrusion story hidden in normal noise. 100% fake data."""
import json
import os
import random
from datetime import datetime, timedelta, timezone

BASE = datetime(2026, 11, 24, 0, 0, 0, tzinfo=timezone.utc)
END = BASE + timedelta(hours=48)
EVIL_IP = "185.220.101.7"
OFFICE = ["203.0.113.10", "203.0.113.22", "198.51.100.45"]


def iso(dt, nanos=False):
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + (".123456789Z" if nanos else "Z")


def aws(t, eid, name, src, ident, ip, params=None, err=None, resp=None, region="us-east-1"):
    r = {"eventVersion": "1.09", "eventTime": iso(t), "eventSource": src, "eventName": name,
         "awsRegion": region, "sourceIPAddress": ip, "userIdentity": ident,
         "requestParameters": params or {}, "eventID": "aws-%06d" % eid}
    if err:
        r["errorCode"] = err
    if resp:
        r["responseElements"] = resp
    return r


def az(t, eid, op, upn, ip, resource, result="Success"):
    claims = {"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": upn}
    return {"time": iso(t), "operationName": op, "category": "Administrative", "resultType": result,
            "callerIpAddress": ip, "identity": {"claims": claims}, "resourceId": resource,
            "location": "global", "correlationId": "corr-%06d" % eid, "eventDataId": "az-%06d" % eid}


def gcp(t, eid, method, svc, email, ip, resource, code=0, project="prod-payments"):
    p = {"methodName": method, "serviceName": svc, "resourceName": resource,
         "authenticationInfo": {"principalEmail": email}, "requestMetadata": {"callerIp": ip}}
    if code:
        p["status"] = {"code": code}
    return {"insertId": "gcp-%06d" % eid, "timestamp": iso(t, nanos=True), "protoPayload": p,
            "resource": {"type": "project", "labels": {"project_id": project, "location": "us-central1"}}}


def generate(outdir, seed=42):
    rnd = random.Random(seed)
    n = [0]

    def nid():
        n[0] += 1
        return n[0]

    A, Z, G = [], [], []
    users = ["alice", "bob", "carol", "dmitri"]
    azusers = ["ops.lead@bank.example", "net.admin@bank.example", "dba@bank.example"]
    gusers = ["data.eng@bank.example", "sre@bank.example", "build@prod-payments.iam.gserviceaccount.com"]

    t = BASE
    while t < END:
        t += timedelta(minutes=rnd.randint(4, 12))
        u = rnd.choice(users)
        ident = {"type": "IAMUser", "userName": u}
        name, src = rnd.choice([("DescribeInstances", "ec2.amazonaws.com"), ("ListBuckets", "s3.amazonaws.com"),
                                ("GetCallerIdentity", "sts.amazonaws.com"), ("ConsoleLogin", "signin.amazonaws.com"),
                                ("PutObject", "s3.amazonaws.com")])
        resp = {"ConsoleLogin": "Success"} if name == "ConsoleLogin" else None
        err = "AccessDenied" if rnd.random() < 0.02 else None
        A.append(aws(t, nid(), name, src, ident, rnd.choice(OFFICE), err=err, resp=resp))

    t = BASE
    while t < END:
        t += timedelta(minutes=rnd.randint(6, 18))
        G.append(gcp(t, nid(), rnd.choice(["storage.objects.get", "compute.instances.list", "jobservice.insert"]),
                     rnd.choice(["storage.googleapis.com", "compute.googleapis.com", "bigquery.googleapis.com"]),
                     rnd.choice(gusers), rnd.choice(OFFICE), "projects/prod-payments/resources/x"))

    t = BASE
    while t < datetime(2026, 11, 25, 7, 15, tzinfo=timezone.utc):
        t += timedelta(minutes=rnd.randint(15, 40))
        Z.append(az(t, nid(), "Microsoft.Compute/virtualMachines/start/action", rnd.choice(azusers),
                    rnd.choice(OFFICE), "/subscriptions/0000/resourceGroups/rg-core/providers/Microsoft.Compute/virtualMachines/vm1"))

    # ---- the intrusion: Nov 24 22:10 -> Nov 25 08:02 --------------------------------------
    t0 = datetime(2026, 11, 24, 22, 10, tzinfo=timezone.utc)
    svc = {"type": "IAMUser", "userName": "svc-batch"}
    for i in range(7):
        A.append(aws(t0 + timedelta(seconds=20 * i), nid(), "AssumeRole", "sts.amazonaws.com", svc, EVIL_IP,
                     err="AccessDenied"))
    root = {"type": "Root", "arn": "arn:aws:iam::111122223333:root"}
    A.append(aws(t0 + timedelta(minutes=21), nid(), "ConsoleLogin", "signin.amazonaws.com", root, EVIL_IP,
                 resp={"ConsoleLogin": "Success"}))
    A.append(aws(t0 + timedelta(minutes=26), nid(), "CreateAccessKey", "iam.amazonaws.com", root, EVIL_IP,
                 params={"userName": "svc-batch"}))
    A.append(aws(t0 + timedelta(minutes=31), nid(), "AttachUserPolicy", "iam.amazonaws.com", root, EVIL_IP,
                 params={"userName": "svc-batch", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}))
    A.append(aws(t0 + timedelta(minutes=37), nid(), "StopLogging", "cloudtrail.amazonaws.com", svc, EVIL_IP,
                 params={"name": "org-trail"}))

    guest = "contractor_ext_vendor.com#EXT#@bank.onmicrosoft.com"
    d2 = datetime(2026, 11, 25, 7, 20, tzinfo=timezone.utc)
    sub = "/subscriptions/0000/resourceGroups/rg-core"
    Z.append(az(d2, nid(), "Microsoft.Authorization/roleAssignments/write", guest, EVIL_IP, sub))
    Z.append(az(d2 + timedelta(minutes=5), nid(), "Microsoft.Storage/storageAccounts/listKeys/action", guest, EVIL_IP,
                sub + "/providers/Microsoft.Storage/storageAccounts/stcustomerdata"))
    Z.append(az(d2 + timedelta(minutes=20), nid(), "Microsoft.Insights/diagnosticSettings/delete", guest, EVIL_IP,
                "/subscriptions/0000/providers/Microsoft.Insights/diagnosticSettings/ship-to-lake"))

    g2 = datetime(2026, 11, 25, 7, 50, tzinfo=timezone.utc)
    bad = "sre@bank.example"
    G.append(gcp(g2, nid(), "google.iam.v1.IAMPolicy.SetIamPolicy", "cloudresourcemanager.googleapis.com", bad, EVIL_IP,
                 "projects/prod-payments"))
    G.append(gcp(g2 + timedelta(minutes=5), nid(), "google.iam.admin.v1.CreateServiceAccountKey", "iam.googleapis.com",
                 bad, EVIL_IP, "projects/prod-payments/serviceAccounts/build@prod-payments.iam.gserviceaccount.com"))
    G.append(gcp(g2 + timedelta(minutes=12), nid(), "google.logging.v2.ConfigServiceV2.DeleteSink",
                 "logging.googleapis.com", bad, EVIL_IP, "organizations/999/sinks/ship-to-lake"))

    os.makedirs(outdir, exist_ok=True)
    A.sort(key=lambda r: r["eventTime"]); Z.sort(key=lambda r: r["time"]); G.sort(key=lambda r: r["timestamp"])
    with open(os.path.join(outdir, "cloudtrail.json"), "w") as fh:
        json.dump({"Records": A}, fh, indent=1)
    with open(os.path.join(outdir, "azure_activity.json"), "w") as fh:
        json.dump({"records": Z}, fh, indent=1)
    with open(os.path.join(outdir, "gcp_audit.jsonl"), "w") as fh:
        for r in G:
            fh.write(json.dumps(r) + "\n")
    return {"aws": len(A), "azure": len(Z), "gcp": len(G)}
