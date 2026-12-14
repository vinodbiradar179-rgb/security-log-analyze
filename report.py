"""Builds the HTML dashboard and CSV export. All log content is HTML-escaped."""
import csv
import os
from datetime import datetime
from html import escape as e

SEV_COLOR = {"CRITICAL": "#b91c1c", "HIGH": "#ea580c", "MEDIUM": "#ca8a04", "LOW": "#2563eb"}


def write_csv(alerts, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["time", "severity", "type", "ip", "user", "count", "source", "detail"])
        for a in alerts:
            w.writerow([a["time"].strftime("%Y-%m-%d %H:%M:%S"), a["severity"], a["type"], a["ip"],
                        a["user"], a["count"], a["source"], a["detail"]])


def _hour_chart(values, color, title):
    top = max(values) or 1
    cols = "".join(
        f'<div class="col" title="{h:02d}:00 - {v}"><div class="bar" style="height:{max(v / top * 100, 2 if v else 0):.0f}%;'
        f'background:{color}"></div><span>{h:02d}</span></div>'
        for h, v in enumerate(values))
    return f'<div class="card"><h3>{e(title)}</h3><div class="hours">{cols}</div></div>'


def _hbars(pairs, color, title):
    top = max([v for _, v in pairs] or [1]) or 1
    rows = "".join(
        f'<div class="hrow"><span class="lbl">{e(str(k))}</span>'
        f'<div class="track"><div class="fill" style="width:{v / top * 100:.0f}%;background:{color}"></div></div>'
        f'<b>{v}</b></div>' for k, v in pairs) or '<p class="muted">Nothing to show.</p>'
    return f'<div class="card"><h3>{e(title)}</h3>{rows}</div>'


def build_html(alerts, stats, sources):
    sev = stats["severity"]
    cards = "".join(
        f'<div class="stat" style="border-top:4px solid {SEV_COLOR[s]}"><b>{sev.get(s, 0)}</b><span>{s.title()}</span></div>'
        for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
    totals = (
        f'<div class="stat"><b>{stats["auth_lines"]}</b><span>Auth log lines</span></div>'
        f'<div class="stat"><b>{stats["auth_failed"]}</b><span>Failed logins</span></div>'
        f'<div class="stat"><b>{stats["web_requests"]}</b><span>Web requests</span></div>'
        f'<div class="stat"><b>{len(alerts)}</b><span>Total alerts</span></div>')

    rows = "".join(
        f'<tr><td>{a["time"]:%H:%M:%S}</td>'
        f'<td><span class="pill" style="background:{SEV_COLOR[a["severity"]]}">{a["severity"]}</span></td>'
        f'<td>{e(a["type"])}</td><td class="mono">{e(a["ip"])}</td><td>{e(a["user"])}</td>'
        f'<td>{e(a["detail"])}</td></tr>' for a in alerts) \
        or '<tr><td colspan="6" class="ok">No suspicious activity detected. All clear.</td></tr>'

    off_rows = "".join(
        f'<tr><td class="mono">{e(ip)}</td><td>{d["failed"]}</td><td>{d["web"]}</td><td>{d["alerts"]}</td></tr>'
        for ip, d in stats["top_offenders"]) or '<tr><td colspan="4" class="muted">None</td></tr>'

    charts = (
        _hour_chart(stats["hourly_fail"], "#ea580c", "Failed SSH logins by hour of day") +
        _hour_chart(stats["hourly_attack"], "#b91c1c", "Web attack requests by hour of day") +
        _hbars(stats["by_type"].most_common(), "#4f46e5", "Alerts by type") +
        _hbars(sorted([(ip, d["failed"] + d["web"]) for ip, d in stats["top_offenders"]], key=lambda kv: -kv[1]), "#0f766e",
               "Top offending IPs (failed logins + web attacks)"))

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Log Analysis Report</title>
<style>
:root{{--bg:#f4f5f7;--card:#fff;--text:#111827;--muted:#6b7280;--line:#e5e7eb}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0f1115;--card:#181b22;--text:#e5e7eb;--muted:#9ca3af;--line:#2a2f3a}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif}}
header{{padding:22px 28px;background:#111827;color:#fff}}header h1{{margin:0;font-size:22px}}header p{{margin:4px 0 0;color:#9ca3af;font-size:13px}}
main{{max-width:1200px;margin:0 auto;padding:20px}}
.grid{{display:grid;gap:14px}}.stats{{grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin-bottom:14px}}
.charts{{grid-template-columns:repeat(auto-fit,minmax(380px,1fr));margin:14px 0}}
.stat,.card{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}}
.stat b{{display:block;font-size:28px}}.stat span{{color:var(--muted);font-size:13px}}
h2{{margin:26px 0 10px;font-size:17px}}h3{{margin:0 0 12px;font-size:14px;color:var(--muted);font-weight:600}}
.hours{{display:flex;gap:3px;align-items:flex-end;height:150px}}
.col{{flex:1;height:100%;display:flex;flex-direction:column;justify-content:flex-end;align-items:center;font-size:9px;color:var(--muted)}}
.bar{{width:100%;border-radius:3px 3px 0 0}}
.hrow{{display:flex;align-items:center;gap:8px;margin:6px 0;font-size:13px}}.lbl{{width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.track{{flex:1;background:var(--line);border-radius:4px;height:12px}}.fill{{height:100%;border-radius:4px}}
.tablewrap{{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:10px}}
table{{width:100%;border-collapse:collapse;font-size:13.5px}}th,td{{padding:9px 12px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}}tr:last-child td{{border-bottom:0}}
.pill{{color:#fff;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}}.mono{{font-family:ui-monospace,Consolas,monospace}}
.muted{{color:var(--muted)}}.ok{{color:#15803d;text-align:center;padding:24px}}
input{{width:100%;padding:9px 12px;margin-bottom:10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--text)}}
footer{{color:var(--muted);font-size:12px;text-align:center;padding:20px}}
</style></head><body>
<header><h1>Automated Log Analysis System &mdash; Intrusion Report</h1>
<p>Generated {datetime.now():%Y-%m-%d %H:%M:%S} &middot; Auth log: {e(sources[0] or "n/a")} &middot; Web log: {e(sources[1] or "n/a")}</p></header>
<main>
<div class="grid stats">{cards}</div>
<div class="grid stats">{totals}</div>
<div class="grid charts">{charts}</div>
<h2>Alerts</h2>
<input id="q" placeholder="Filter alerts (IP, type, severity, user...)" oninput="f()">
<div class="tablewrap"><table id="t"><thead><tr><th>Time</th><th>Severity</th><th>Type</th><th>Source IP</th><th>User</th><th>Details</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<h2>Top offenders</h2>
<div class="tablewrap"><table><thead><tr><th>IP address</th><th>Failed logins</th><th>Web attacks</th><th>Alerts</th></tr></thead>
<tbody>{off_rows}</tbody></table></div>
</main>
<footer>Detection rules: brute force (5+ failures in 2 min), success after failures, logins 01:00-05:00, SQLi / traversal / XSS / command injection / scanners in web logs.</footer>
<script>
function f(){{var v=document.getElementById('q').value.toLowerCase();
document.querySelectorAll('#t tbody tr').forEach(function(r){{r.style.display=r.textContent.toLowerCase().indexOf(v)>-1?'':'none'}})}}
</script></body></html>"""


def write_report(alerts, stats, sources, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    html_path = os.path.join(out_dir, "report.html")
    csv_path = os.path.join(out_dir, "alerts.csv")
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(build_html(alerts, stats, sources))
    write_csv(alerts, csv_path)
    return html_path, csv_path
