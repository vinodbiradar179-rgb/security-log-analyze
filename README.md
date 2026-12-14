# Automated Log Analysis System for Detecting Brute-Force and Suspicious Activity

A mini SOC (Security Operations Center) tool. It reads SSH authentication logs and web-server
access logs, applies detection rules, and produces an interactive HTML dashboard plus a CSV report.

**Requirements:** Python 3.8+ only. No pip installs, no internet.

## Run it (one command)

    python run.py

(Use `python3 run.py` on Mac/Linux.) It generates sample logs containing normal traffic plus
injected attacks, analyzes them, prints alerts in the terminal, and opens `output/report.html`.

## Detection rules
| # | Rule | Severity |
|---|------|----------|
| 1 | Brute force: 5+ failed SSH logins from one IP within 2 minutes | HIGH |
| 2 | Successful login right after 5+ failures from the same IP (possible compromise) | CRITICAL |
| 3 | Successful login between 01:00 and 05:00 (unusual time) | MEDIUM |
| 4 | Web attacks in request URLs: SQL injection, path traversal, XSS, command injection | HIGH / MEDIUM / CRITICAL |
| 5 | Scanner tools in User-Agent (sqlmap, nikto, nmap...) and sensitive-file probing | MEDIUM / LOW |
| 6 | Top-offenders summary (failed logins + web attacks per IP) | - |

Thresholds are editable in the `CONFIG` dict at the top of `detectors.py`.

## 4-minute demo script
1. `python run.py --clean` : normal logs only, dashboard shows **no alerts**.
2. `python run.py --attack` : appends a live brute-force + SQL injection from a new IP; refresh shows alerts.
3. `python run.py` : full dataset with every attack type; walk through the charts and the alert table
   (use the filter box, e.g. type `203.0.113.45`).
4. Open `output/alerts.csv` to show the exported report.
5. Show the raw lines in `logs/auth.log` and `logs/access.log` to explain what the rules matched.

## Analyze your own logs
    python run.py --auth /var/log/auth.log --web /var/log/apache2/access.log

Auth logs must be standard Linux `sshd` syslog format; web logs must be Apache/Nginx combined format.

## Files
- `run.py` : entry point and CLI
- `detectors.py` : log parsers and all detection rules
- `log_generator.py` : creates realistic fake logs and simulated attacks
- `report.py` : HTML dashboard and CSV export (all log content is HTML-escaped to stop log-injection XSS)

## How it works
    Log file -> Parser (regex) -> Detection rules -> Alerts -> Dashboard / CSV

Brute force uses a sliding time window per IP; compromise detection looks back 10 minutes
before each successful login; web payloads are URL-decoded (twice, to catch double encoding)
before signature matching.

All IPs in the sample data are from reserved documentation ranges (RFC 5737) or private ranges.
