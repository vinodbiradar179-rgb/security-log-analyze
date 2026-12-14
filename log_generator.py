"""Generates realistic sample logs: normal traffic plus (optionally) injected attacks."""
import os
import random
from datetime import datetime, timedelta

USERS = ["alice", "bob", "carol", "dave"]
INTERNAL = {"alice": "10.0.0.5", "bob": "10.0.0.8", "carol": "10.0.0.12", "dave": "10.0.0.21"}
GOOD_URLS = ["/", "/index.html", "/about", "/contact", "/products?id=%d", "/products?id=%d",
             "/blog/post-%d", "/static/app.js", "/static/style.css", "/login", "/cart", "/api/items?page=%d"]
GOOD_UA = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0",
           "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5) Safari/605.1",
           "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0",
           "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1) Mobile Safari/604.1"]


def _auth_line(ts, pid, msg, host="webserver"):
    return ts, f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {host} sshd[{pid}]: {msg}"


def _web_line(ts, ip, method, url, status, size, ua, ref="-"):
    return ts, f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0530] "{method} {url} HTTP/1.1" {status} {size} "{ref}" "{ua}"'


def _write(path, rows):
    rows.sort(key=lambda r: r[0])
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for _, line in rows:
            fh.write(line + "\n")


# ------------------------------------------------------------------ normal
def _normal_auth(base, rnd):
    rows = []
    for _ in range(70):
        user = rnd.choice(USERS)
        ts = base + timedelta(seconds=rnd.randint(8 * 3600, 21 * 3600))
        pid = rnd.randint(1000, 30000)
        rows.append(_auth_line(ts, pid, f"Accepted password for {user} from {INTERNAL[user]} "
                                        f"port {rnd.randint(40000, 60000)} ssh2"))
        rows.append(_auth_line(ts + timedelta(seconds=1), pid,
                               f"pam_unix(sshd:session): session opened for user {user}"))
        rows.append(_auth_line(ts + timedelta(minutes=rnd.randint(2, 90)), pid,
                               f"Received disconnect from {INTERNAL[user]} port 50000:11: disconnected by user"))
    for _ in range(10):                                   # harmless typos, one at a time
        user = rnd.choice(USERS)
        ts = base + timedelta(seconds=rnd.randint(8 * 3600, 21 * 3600))
        rows.append(_auth_line(ts, rnd.randint(1000, 30000),
                               f"Failed password for {user} from {INTERNAL[user]} "
                               f"port {rnd.randint(40000, 60000)} ssh2"))
    return rows


def _normal_web(base, rnd):
    rows = []
    for _ in range(450):
        ts = base + timedelta(seconds=rnd.randint(6 * 3600, 23 * 3600))
        url = rnd.choice(GOOD_URLS)
        if "%d" in url:
            url = url % rnd.randint(1, 60)
        ip = "172.16.%d.%d" % (rnd.randint(0, 5), rnd.randint(2, 250))
        status = rnd.choices([200, 304, 404, 301], weights=[80, 10, 7, 3])[0]
        rows.append(_web_line(ts, ip, "GET", url, status, rnd.randint(200, 9000), rnd.choice(GOOD_UA)))
    return rows


# ----------------------------------------------------------------- attacks
def _brute_force(base, rnd, ip="203.0.113.45", start="02:14:00", n=60):
    h, m, s = map(int, start.split(":"))
    t0 = base.replace(hour=h, minute=m, second=s)
    names = ["root", "admin", "test", "oracle", "ubuntu", "postgres"]
    rows = []
    for i in range(n):
        ts = t0 + timedelta(seconds=i * 2 + rnd.randint(0, 1))
        rows.append(_auth_line(ts, rnd.randint(1000, 30000),
                               f"Failed password for invalid user {rnd.choice(names)} from {ip} "
                               f"port {rnd.randint(30000, 65000)} ssh2"))
    return rows


def _compromise(base, rnd, ip="198.51.100.23"):
    t0 = base.replace(hour=3, minute=26, second=10)
    rows = []
    for i in range(14):
        rows.append(_auth_line(t0 + timedelta(seconds=i * 4), rnd.randint(1000, 30000),
                               f"Failed password for bob from {ip} port {rnd.randint(30000, 65000)} ssh2"))
    ts = t0 + timedelta(seconds=64)
    rows.append(_auth_line(ts, 31337, f"Accepted password for bob from {ip} port 44122 ssh2"))
    return rows


def _odd_hour(base):
    ts = base.replace(hour=4, minute=5, second=33)
    return [_auth_line(ts, 4242, "Accepted password for carol from 10.0.0.12 port 51234 ssh2")]


def _web_attacks(base, rnd):
    rows = []
    t = base.replace(hour=2, minute=20, second=0)
    sqli = ["/products?id=1' OR 1=1--", "/products?id=1 UNION SELECT username,password FROM users--",
            "/login?user=admin'--", "/products?id=5;DROP TABLE users", "/search?q=1' OR '1'='1",
            "/products?id=%27%20OR%201%3D1--", "/products?id=1 AND SLEEP(5)",
            "/products?id=1 UNION SELECT table_name FROM information_schema.tables"]
    for i, u in enumerate(sqli):
        rows.append(_web_line(t + timedelta(seconds=i * 3), "203.0.113.45", "GET", u,
                              rnd.choice([200, 500]), 512, "sqlmap/1.7.2#stable (https://sqlmap.org)"))
    t = base.replace(hour=11, minute=42, second=0)
    for i, u in enumerate(["/download?file=../../etc/passwd", "/static/..%2f..%2f..%2fetc/passwd",
                           "/download?file=..\\..\\windows\\win.ini", "/view?page=../../../etc/shadow"]):
        rows.append(_web_line(t + timedelta(seconds=i * 5), "192.0.2.99", "GET", u, 403, 199, GOOD_UA[2]))
    t = base.replace(hour=15, minute=8, second=0)
    for i, u in enumerate(["/search?q=<script>alert(1)</script>", "/comment?t=<img src=x onerror=alert(1)>",
                           "/profile?name=%3Cscript%3Edocument.cookie%3C/script%3E"]):
        rows.append(_web_line(t + timedelta(seconds=i * 7), "198.51.100.77", "GET", u, 200, 1034, GOOD_UA[0]))
    rows.append(_web_line(base.replace(hour=16, minute=30, second=5), "192.0.2.150", "GET",
                          "/ping?host=8.8.8.8;cat /etc/passwd", 500, 330, "curl/8.4.0"))
    t = base.replace(hour=1, minute=5, second=0)
    for i, u in enumerate(["/.env", "/.git/config", "/phpmyadmin/", "/wp-login.php", "/admin.php", "/server-status"]):
        rows.append(_web_line(t + timedelta(seconds=i * 2), "198.51.100.200", "GET", u, 404, 162,
                              "Nikto/2.5.0 (Evasions:None) (Test:Port Check)"))
    return rows


# ------------------------------------------------------------------ public
def generate(auth_path, web_path, with_attacks=True, seed=42):
    rnd = random.Random(seed)
    base = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    auth, web = _normal_auth(base, rnd), _normal_web(base, rnd)
    if with_attacks:
        auth += _brute_force(base, rnd) + _compromise(base, rnd) + _odd_hour(base)
        web += _web_attacks(base, rnd)
    _write(auth_path, auth)
    _write(web_path, web)


def append_attack(auth_path, web_path):
    """Live-demo helper: appends a fresh brute-force burst + SQL injection to the existing logs."""
    rnd = random.Random()
    now = datetime.now().replace(microsecond=0)
    ip = "45.155.%d.%d" % (rnd.randint(1, 250), rnd.randint(1, 250))
    start = now - timedelta(seconds=100)
    rows = []
    for i in range(50):
        rows.append(_auth_line(start + timedelta(seconds=i * 2), rnd.randint(1000, 30000),
                               f"Failed password for invalid user {rnd.choice(['root', 'admin', 'guest'])} "
                               f"from {ip} port {rnd.randint(30000, 65000)} ssh2"))
    with open(auth_path, "a", encoding="utf-8") as fh:
        for _, line in rows:
            fh.write(line + "\n")
    with open(web_path, "a", encoding="utf-8") as fh:
        for i, u in enumerate(["/products?id=1' OR 1=1--", "/login?user=admin'--"]):
            fh.write(_web_line(now + timedelta(seconds=i), ip, "GET", u, 200, 480, "sqlmap/1.7.2")[1] + "\n")
    return ip
