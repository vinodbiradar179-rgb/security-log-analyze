"""Parsing and detection rules for the Log Analyzer (standard library only)."""
import re
from collections import Counter, defaultdict
from datetime import datetime
from urllib.parse import unquote_plus

# ---------------------------------------------------------------- settings
CONFIG = {
    "BRUTE_FORCE_THRESHOLD": 5,      # failed logins ...
    "BRUTE_FORCE_WINDOW_SEC": 120,   # ... within this many seconds
    "COMPROMISE_LOOKBACK_SEC": 600,  # failures before a success to look back over
    "ODD_HOUR_START": 1,             # logins from 01:00 ...
    "ODD_HOUR_END": 5,               # ... up to 04:59 are suspicious
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

# ---------------------------------------------------------------- regexes
IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
AUTH_LINE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)
FAILED = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from " + IP)
ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from " + IP)
WEB_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>.*?) HTTP/[\d.]+" '
    r'(?P<status>\d{3}) (?P<size>\S+) "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"'
)

# (name, regex, severity)
WEB_SIGNATURES = [
    ("SQL Injection",
     re.compile(r"(\bunion\b.+\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|\bor\b\s+['\"]\w+['\"]\s*=\s*['\"]"
                r"|;\s*drop\s+table|sleep\(\d+\)|information_schema|--\s*$|'\s*--)", re.I),
     "HIGH"),
    ("Path Traversal",
     re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|boot\.ini|win\.ini)", re.I),
     "HIGH"),
    ("Cross-Site Scripting (XSS)",
     re.compile(r"(<\s*script|javascript:|onerror\s*=|onload\s*=|<\s*img[^>]+src|<\s*iframe)", re.I),
     "MEDIUM"),
    ("Command Injection",
     re.compile(r"((;|\||&&)\s*(cat|ls|wget|curl|nc|bash|sh|whoami|id|uname)\b|`[^`]+`|\$\()", re.I),
     "CRITICAL"),
    ("Sensitive File Probe",
     re.compile(r"(/\.env|/\.git/|wp-login|/phpmyadmin|/admin\.php|/server-status|/config\.php\.bak)", re.I),
     "LOW"),
]
SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|hydra|wpscan|acunetix)", re.I)


def _syslog_time(ts, year):
    clean = re.sub(r"\s+", " ", ts)
    return datetime.strptime("%s %s" % (year, clean), "%Y %b %d %H:%M:%S")


def _web_time(ts):
    return datetime.strptime(ts[:20], "%d/%b/%Y:%H:%M:%S")


def _alert(ts, severity, kind, ip, detail, source, user="-", count=1):
    return {"time": ts, "severity": severity, "type": kind, "ip": ip,
            "user": user, "detail": detail, "source": source, "count": count}


# ---------------------------------------------------------------- auth log
def parse_auth(path, year=None):
    year = year or datetime.now().year
    events, total = [], 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            total += 1
            m = AUTH_LINE.match(line.strip())
            if not m:
                continue
            ts = _syslog_time(m["ts"], year)
            f = FAILED.search(m["msg"])
            if f:
                events.append((ts, "fail", f["ip"], f["user"]))
                continue
            a = ACCEPTED.search(m["msg"])
            if a:
                events.append((ts, "ok", a["ip"], a["user"]))
    events.sort()
    return events, total


def analyze_auth(events):
    cfg = CONFIG
    alerts = []
    fails = defaultdict(list)          # ip -> [(ts, user)]
    hourly_fail = [0] * 24
    ok_count = 0
    for ts, kind, ip, user in events:
        if kind == "fail":
            fails[ip].append((ts, user))
            hourly_fail[ts.hour] += 1

    # 1) brute force: >= N failures inside a sliding window
    for ip, evs in fails.items():
        times = [e[0] for e in evs]
        best, best_start, j = 0, None, 0
        for i in range(len(times)):
            while (times[i] - times[j]).total_seconds() > cfg["BRUTE_FORCE_WINDOW_SEC"]:
                j += 1
            if i - j + 1 > best:
                best, best_start = i - j + 1, times[j]
        if best >= cfg["BRUTE_FORCE_THRESHOLD"]:
            users = sorted({u for _, u in evs})
            shown = ", ".join(users[:6]) + (" ..." if len(users) > 6 else "")
            alerts.append(_alert(
                best_start, "HIGH", "Brute-Force Attack", ip,
                f"{best} failed logins within {cfg['BRUTE_FORCE_WINDOW_SEC'] // 60} min "
                f"({len(evs)} total). Usernames tried: {shown}",
                "auth", count=len(evs)))

    # 2) success after many failures  &  3) unusual login hour
    for ts, kind, ip, user in events:
        if kind != "ok":
            continue
        ok_count += 1
        prior = [t for t, _ in fails.get(ip, [])
                 if 0 <= (ts - t).total_seconds() <= cfg["COMPROMISE_LOOKBACK_SEC"]]
        if len(prior) >= cfg["BRUTE_FORCE_THRESHOLD"]:
            alerts.append(_alert(
                ts, "CRITICAL", "Possible Account Compromise", ip,
                f"Successful login for '{user}' right after {len(prior)} failed attempts "
                f"from the same IP", "auth", user=user))
        if cfg["ODD_HOUR_START"] <= ts.hour < cfg["ODD_HOUR_END"]:
            alerts.append(_alert(
                ts, "MEDIUM", "Unusual Login Time", ip,
                f"Successful login for '{user}' at {ts:%H:%M} "
                f"(outside normal hours)", "auth", user=user))

    stats = {
        "auth_failed": sum(len(v) for v in fails.values()),
        "auth_ok": ok_count,
        "hourly_fail": hourly_fail,
        "fail_by_ip": Counter({ip: len(v) for ip, v in fails.items()}),
    }
    return alerts, stats


# ---------------------------------------------------------------- web log
def analyze_web(path):
    grouped = {}                     # (ip, type) -> aggregated alert
    total = parsed = 0
    status_counts = Counter()
    hourly_attack = [0] * 24
    attack_by_ip = Counter()

    def add(ts, sev, kind, ip, example, prefix):
        key = (ip, kind)
        if key in grouped:
            grouped[key]["count"] += 1
        else:
            grouped[key] = _alert(ts, sev, kind, ip, prefix + example, "web", count=1)
        attack_by_ip[ip] += 1
        hourly_attack[ts.hour] += 1

    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            total += 1
            m = WEB_LINE.match(line.strip())
            if not m:
                continue
            parsed += 1
            ts = _web_time(m["ts"])
            status_counts[m["status"][0] + "xx"] += 1
            url = m["url"]
            decoded = unquote_plus(unquote_plus(url))      # handles double encoding
            for name, rx, sev in WEB_SIGNATURES:
                if rx.search(url) or rx.search(decoded):
                    add(ts, sev, name, m["ip"], decoded[:90], "Example request: ")
            sc = SCANNER_UA.search(m["ua"])
            if sc:
                add(ts, "MEDIUM", "Scanner / Attack Tool", m["ip"], m["ua"][:60],
                    "Tool signature in User-Agent: ")

    alerts = list(grouped.values())
    for a in alerts:
        a["detail"] = f"{a['count']} request(s). {a['detail']}"
    stats = {"web_requests": parsed, "web_lines": total, "web_status": status_counts,
             "hourly_attack": hourly_attack, "attack_by_ip": attack_by_ip}
    return alerts, stats


# ---------------------------------------------------------------- combine
def run_analysis(auth_path=None, web_path=None):
    alerts, stats = [], {
        "auth_failed": 0, "auth_ok": 0, "auth_lines": 0, "hourly_fail": [0] * 24,
        "fail_by_ip": Counter(), "web_requests": 0, "web_lines": 0,
        "web_status": Counter(), "hourly_attack": [0] * 24, "attack_by_ip": Counter(),
    }
    if auth_path:
        events, n = parse_auth(auth_path)
        a, s = analyze_auth(events)
        alerts += a
        stats.update(s)
        stats["auth_lines"] = n
    if web_path:
        a, s = analyze_web(web_path)
        alerts += a
        stats.update(s)

    alerts.sort(key=lambda x: (SEVERITY_ORDER[x["severity"]], x["time"]))
    stats["severity"] = Counter(a["severity"] for a in alerts)
    stats["by_type"] = Counter(a["type"] for a in alerts)

    offenders = defaultdict(lambda: {"failed": 0, "web": 0, "alerts": 0})
    for ip, n in stats["fail_by_ip"].items():
        offenders[ip]["failed"] = n
    for ip, n in stats["attack_by_ip"].items():
        offenders[ip]["web"] = n
    for a in alerts:
        offenders[a["ip"]]["alerts"] += 1
    ranked = sorted(offenders.items(),
                    key=lambda kv: (kv[1]["alerts"] > 0, kv[1]["failed"] + kv[1]["web"] * 3),
                    reverse=True)
    stats["top_offenders"] = [(ip, d) for ip, d in ranked if d["alerts"] > 0][:10]
    return alerts, stats
