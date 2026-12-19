#!/usr/bin/env python3
"""SOC Log Analyzer - detect SSH brute-force and suspicious logins in Linux auth logs.

Usage:
    python3 log_analyzer.py sample_logs/auth.log
    python3 log_analyzer.py /var/log/auth.log --threshold 5 --json report.json
"""
import argparse
import json
import re
from collections import Counter, defaultdict

FAILED = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)")
INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+)")
SUDO = re.compile(r"sudo:\s+(?P<user>\S+) : .*COMMAND=(?P<cmd>.+)")
TIME = re.compile(r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})")


def analyze(lines, threshold):
    failed_by_ip = Counter()
    users_by_ip = defaultdict(set)
    invalid_users = Counter()
    logins = []
    sudo_cmds = []
    first_seen = {}

    for line in lines:
        ts_match = TIME.match(line)
        ts = ts_match.group("ts") if ts_match else "?"
        if m := FAILED.search(line):
            ip = m.group("ip")
            failed_by_ip[ip] += 1
            users_by_ip[ip].add(m.group("user"))
            first_seen.setdefault(ip, ts)
        elif m := ACCEPTED.search(line):
            logins.append({"time": ts, "user": m.group("user"), "ip": m.group("ip")})
        if m := INVALID.search(line):
            invalid_users[m.group("user")] += 1
        if m := SUDO.search(line):
            sudo_cmds.append({"time": ts, "user": m.group("user"), "command": m.group("cmd").strip()})

    brute_force = [
        {"ip": ip, "failed_attempts": n, "usernames_tried": sorted(users_by_ip[ip]), "first_seen": first_seen[ip]}
        for ip, n in failed_by_ip.most_common() if n >= threshold
    ]
    attacker_ips = {b["ip"] for b in brute_force}
    # A successful login from an IP that was brute-forcing is the highest-priority alert
    compromised = [l for l in logins if l["ip"] in attacker_ips]

    return {
        "summary": {
            "lines_parsed": len(lines),
            "failed_logins": sum(failed_by_ip.values()),
            "successful_logins": len(logins),
            "brute_force_sources": len(brute_force),
        },
        "alerts": {
            "possible_compromise": compromised,
            "brute_force": brute_force,
        },
        "top_invalid_usernames": invalid_users.most_common(10),
        "successful_logins": logins,
        "sudo_commands": sudo_cmds,
    }


def print_report(r):
    s = r["summary"]
    print("=" * 60)
    print(" SOC LOG ANALYZER REPORT")
    print("=" * 60)
    print(f"Lines parsed: {s['lines_parsed']} | Failed logins: {s['failed_logins']} | "
          f"Successful logins: {s['successful_logins']}")
    if r["alerts"]["possible_compromise"]:
        print("\n[CRITICAL] Successful login from a brute-forcing IP:")
        for l in r["alerts"]["possible_compromise"]:
            print(f"  {l['time']}  user={l['user']}  ip={l['ip']}")
    print(f"\n[HIGH] Brute-force sources ({s['brute_force_sources']}):")
    for b in r["alerts"]["brute_force"]:
        print(f"  {b['ip']:<16} {b['failed_attempts']:>4} attempts  first seen {b['first_seen']}  "
              f"users: {', '.join(b['usernames_tried'][:5])}")
    if r["top_invalid_usernames"]:
        print("\n[INFO] Most-tried invalid usernames:")
        for user, n in r["top_invalid_usernames"]:
            print(f"  {user:<15} {n}")
    if r["sudo_commands"]:
        print("\n[INFO] sudo commands:")
        for c in r["sudo_commands"]:
            print(f"  {c['time']}  {c['user']}: {c['command']}")


def main():
    p = argparse.ArgumentParser(description="Detect SSH brute-force and suspicious logins in auth logs")
    p.add_argument("logfile")
    p.add_argument("--threshold", type=int, default=5, help="failed attempts before an IP is flagged (default 5)")
    p.add_argument("--json", metavar="FILE", help="also save the report as JSON")
    a = p.parse_args()
    with open(a.logfile, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    report = analyze(lines, a.threshold)
    print_report(report)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\nJSON report saved to {a.json}")


if __name__ == "__main__":
    main()
