"""Self-contained HTML executive report. No JS, no CDN: safe to email or print to PDF."""
import html
from datetime import datetime, timezone

SEV_COLOR = {"critical": "#b3261e", "high": "#c2570c", "medium": "#9a7b00", "low": "#4b5563"}


def render(conn, findings, cov, integrity, title="Multi-cloud audit log lake: executive report"):
    e = html.escape
    total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    span = conn.execute("SELECT MIN(ts), MAX(ts) FROM events").fetchone()
    sev = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_COLOR}
    ok, problems = integrity
    gaps = [c for c in cov if c["status"] == "GAP"]
    if sev["critical"] or gaps or not ok:
        verdict = "ACTION REQUIRED"
        vcolor = "#b3261e"
    else:
        verdict, vcolor = "NO CRITICAL ISSUES", "#1b6e3c"

    def pill(s):
        return '<span style="background:%s;color:#fff;padding:2px 8px;border-radius:10px;font-size:12px">%s</span>' % (SEV_COLOR.get(s, "#444"), e(s.upper()))

    rows_f = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            pill(f["severity"]), e(f["ts"]), e(f["cloud"].upper()), e(f["title"]), e(f["actor"]),
            e(f["source_ip"]), e(f["mitre"])) for f in findings) or '<tr><td colspan="7">No findings.</td></tr>'
    rows_c = "".join(
        '<tr><td>%s</td><td>%d</td><td>%s</td><td>%s h</td><td style="font-weight:600;color:%s">%s</td></tr>' % (
            e(c["cloud"].upper()), c["events"], e(c["last_event"]), c["silent_hours"],
            "#b3261e" if c["status"] == "GAP" else "#1b6e3c", c["status"]) for c in cov)
    ctrls = sorted({c.strip() for f in findings for c in f["controls"].split(";") if c.strip()})
    prob_html = "" if ok else "<ul>%s</ul>" % "".join("<li>%s</li>" % e(p) for p in problems)
    return """<!doctype html><html lang="en"><meta charset="utf-8"><title>%(title)s</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:1000px;margin:32px auto;padding:0 16px;color:#1f2328}
h1{font-size:24px;margin:0}h2{font-size:17px;margin:28px 0 8px;border-bottom:1px solid #d0d7de;padding-bottom:4px}
table{border-collapse:collapse;width:100%%;font-size:13px}td,th{border-bottom:1px solid #e5e7eb;padding:6px 8px;text-align:left;vertical-align:top}
.kpi{display:flex;gap:12px;flex-wrap:wrap}.k{border:1px solid #d0d7de;border-radius:8px;padding:10px 16px;min-width:130px}
.k b{display:block;font-size:22px}.v{display:inline-block;color:#fff;padding:6px 14px;border-radius:6px;font-weight:700}
small{color:#57606a}</style>
<h1>%(title)s</h1><small>Generated %(now)s. Data window %(a)s to %(b)s UTC.</small>
<p><span class="v" style="background:%(vcolor)s">%(verdict)s</span></p>
<div class="kpi"><div class="k"><b>%(total)d</b>events in lake</div>
<div class="k"><b style="color:#b3261e">%(crit)d</b>critical findings</div>
<div class="k"><b style="color:#c2570c">%(high)d</b>high findings</div>
<div class="k"><b style="color:%(gcolor)s">%(ngap)d</b>clouds with logging gaps</div>
<div class="k"><b style="color:%(icolor)s">%(istate)s</b>evidence integrity</div></div>
<h2>Board-level questions this answers</h2>
<ol><li>Can we show every privileged action across AWS, Azure and GCP in one place? <b>Yes: %(total)d events, one schema.</b></li>
<li>Is any cloud blind right now? <b>%(gapmsg)s</b></li>
<li>Can the evidence be trusted in front of a regulator? <b>%(imsg)s</b></li></ol>
<h2>Logging coverage</h2><table><tr><th>Cloud</th><th>Events</th><th>Last event</th><th>Silent for</th><th>Status</th></tr>%(rows_c)s</table>
<h2>Findings</h2><table><tr><th>Severity</th><th>Time (UTC)</th><th>Cloud</th><th>What happened</th><th>Who</th><th>Source IP</th><th>MITRE</th></tr>%(rows_f)s</table>
<h2>Control mapping touched by these findings</h2><p>%(ctrls)s</p>
<h2>Evidence integrity</h2><p>%(iexp)s</p>%(prob)s
<small>Synthetic demo data unless you ingested your own logs.</small></html>""" % dict(
        title=e(title), now=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"), a=e(span[0] or "-"), b=e(span[1] or "-"),
        vcolor=vcolor, verdict=verdict, total=total, crit=sev["critical"], high=sev["high"], ngap=len(gaps),
        gcolor="#b3261e" if gaps else "#1b6e3c", icolor="#1b6e3c" if ok else "#b3261e", istate="VERIFIED" if ok else "BROKEN",
        gapmsg=("%s silent, investigate immediately." % ", ".join(g["cloud"].upper() for g in gaps)) if gaps else "No, all clouds reporting.",
        imsg="Hash chain verified, no tampering detected." if ok else "NO. Stored history was modified.",
        rows_c=rows_c, rows_f=rows_f, ctrls=e("; ".join(ctrls)) or "None",
        iexp="Every ingest batch is SHA-256 chained to the previous one. Any edit or deletion of stored events breaks the chain and is reported here.",
        prob=prob_html)
