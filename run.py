#!/usr/bin/env python3
"""Automated Log Analysis System for Detecting Brute-Force and Suspicious Activity.

Run with ONE command (no installs needed, standard library only):

    python run.py                 full demo: generate logs (with attacks) -> analyze -> open dashboard
    python run.py --clean         generate NORMAL logs only (demo step 1: no alerts)
    python run.py --attack        append a fresh live attack to the logs, then analyze (demo step 2)
    python run.py --auth A --web W   analyze your own log files (no generation)
"""
import argparse
import os
import sys
import webbrowser

from detectors import run_analysis
from log_generator import append_attack, generate
from report import write_report

HERE = os.path.dirname(os.path.abspath(__file__))
AUTH = os.path.join(HERE, "logs", "auth.log")
WEB = os.path.join(HERE, "logs", "access.log")
OUT = os.path.join(HERE, "output")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--clean", action="store_true", help="generate normal logs only (no attacks)")
    ap.add_argument("--attack", action="store_true", help="append a new attack to existing logs, then analyze")
    ap.add_argument("--auth", help="path to your own SSH auth.log")
    ap.add_argument("--web", help="path to your own Apache/Nginx access.log")
    ap.add_argument("--no-open", action="store_true", help="do not open the browser")
    args = ap.parse_args()

    if args.auth or args.web:
        auth, web = args.auth, args.web
        for p in (auth, web):
            if p and not os.path.isfile(p):
                sys.exit("File not found: " + p)
    else:
        auth, web = AUTH, WEB
        if args.attack:
            if not (os.path.isfile(AUTH) and os.path.isfile(WEB)):
                generate(AUTH, WEB, with_attacks=False)
                print("[*] No logs found - generated clean logs first.")
            ip = append_attack(AUTH, WEB)
            print("[*] Simulated live attack from %s appended to the logs." % ip)
        else:
            generate(AUTH, WEB, with_attacks=not args.clean)
            print("[*] Generated %s logs in %s" % ("CLEAN" if args.clean else "sample (normal + attack)",
                                                    os.path.join(HERE, "logs")))

    alerts, stats = run_analysis(auth, web)

    print("\n" + "=" * 78)
    print(" LOG ANALYSIS RESULT")
    print("=" * 78)
    print(" Auth lines: %d | Failed logins: %d | Web requests: %d" %
          (stats["auth_lines"], stats["auth_failed"], stats["web_requests"]))
    print(" Alerts -> CRITICAL: %d  HIGH: %d  MEDIUM: %d  LOW: %d" %
          tuple(stats["severity"].get(s, 0) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")))
    print("-" * 78)
    if not alerts:
        print(" No suspicious activity detected. All clear.")
    for a in alerts:
        print(" [%-8s] %s  %-28s %-16s" % (a["severity"], a["time"].strftime("%H:%M:%S"), a["type"], a["ip"]))
        print("            %s" % a["detail"])
    print("=" * 78)

    html_path, csv_path = write_report(alerts, stats, (auth, web), OUT)
    print(" Dashboard : %s" % html_path)
    print(" CSV export: %s" % csv_path)
    if not args.no_open:
        webbrowser.open("file://" + os.path.abspath(html_path))


if __name__ == "__main__":
    main()
