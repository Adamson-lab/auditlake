import argparse
import json
import os
import sys

from . import detect, generate, normalize, report, store


def main(argv=None):
    p = argparse.ArgumentParser(prog="auditlake", description="Multi-cloud audit log lake")
    p.add_argument("--db", default="out/lake.db")
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate", help="write synthetic sample logs"); g.add_argument("--out", default="samples")
    i = sub.add_parser("ingest", help="normalise and load logs"); i.add_argument("cloud", choices=list(normalize.NORMALIZERS)); i.add_argument("path")
    d = sub.add_parser("detect", help="run detections + coverage"); d.add_argument("--json", action="store_true")
    d.add_argument("--gap-hours", type=float, default=6.0)
    sub.add_parser("verify", help="verify hash chain")
    r = sub.add_parser("report", help="write HTML executive report"); r.add_argument("--out", default="out/report.html"); r.add_argument("--gap-hours", type=float, default=6.0)
    sub.add_parser("demo", help="generate, ingest, detect, report in one go")
    a = p.parse_args(argv)

    if a.cmd == "generate":
        print(json.dumps(generate.generate(a.out))); return 0
    os.makedirs(os.path.dirname(a.db) or ".", exist_ok=True)
    if a.cmd == "demo":
        if os.path.exists(a.db):
            os.remove(a.db)
        counts = generate.generate("samples")
        conn = store.connect(a.db)
        for cloud, f in (("aws", "cloudtrail.json"), ("azure", "azure_activity.json"), ("gcp", "gcp_audit.jsonl")):
            store.ingest(conn, normalize.normalize_file(cloud, os.path.join("samples", f)), source=f)
        fnd, cov = detect.run_detections(conn), detect.coverage(conn)
        out = "out/report.html"
        open(out, "w", encoding="utf-8").write(report.render(conn, fnd, cov, store.verify(conn)))
        print("ingested %s -> %d findings, %d gap(s). Open %s" % (counts, len(fnd), sum(c["status"] == "GAP" for c in cov), out))
        return 0
    conn = store.connect(a.db)
    if a.cmd == "ingest":
        n = store.ingest(conn, normalize.normalize_file(a.cloud, a.path), source=os.path.basename(a.path))
        print("ingested %d new events" % n)
    elif a.cmd == "detect":
        fnd, cov = detect.run_detections(conn), detect.coverage(conn, a.gap_hours)
        if a.json:
            print(json.dumps({"findings": fnd, "coverage": cov}, indent=2))
        else:
            for f in fnd:
                print("[%-8s] %s %-5s %s by %s from %s" % (f["severity"].upper(), f["ts"], f["cloud"], f["title"], f["actor"], f["source_ip"]))
            for c in cov:
                print("coverage %-5s %-4s last=%s silent=%sh" % (c["cloud"], c["status"], c["last_event"], c["silent_hours"]))
        return 2 if any(f["severity"] == "critical" for f in fnd) or any(c["status"] == "GAP" for c in cov) else 0
    elif a.cmd == "verify":
        ok, probs = store.verify(conn)
        print("integrity VERIFIED" if ok else "integrity BROKEN:\n" + "\n".join(probs))
        return 0 if ok else 3
    elif a.cmd == "report":
        fnd, cov = detect.run_detections(conn), detect.coverage(conn, a.gap_hours)
        open(a.out, "w", encoding="utf-8").write(report.render(conn, fnd, cov, store.verify(conn)))
        print("wrote", a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
