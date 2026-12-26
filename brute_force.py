"""Brute-force logon detector for the SOC home lab (defensive).

Reads an authentication CSV (timestamp,user,src,result) and flags accounts
with many failed logons in a short window (MITRE ATT&CK T1110.001, Password
Guessing). This complements password_spray.py: spraying is *one password
tried against many accounts*, brute force is *many passwords tried against
one account*. A success after a burst of failures is escalated to CRITICAL,
because the guessing may have worked.
"""
import csv
import sys
from collections import defaultdict
from datetime import datetime

FAILURE_THRESHOLD = 10
WINDOW_MINUTES = 10


def load_rows(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def detect_brute_force(rows, threshold=FAILURE_THRESHOLD, window_minutes=WINDOW_MINUTES):
    failures = defaultdict(list)
    successes = defaultdict(list)
    for row in rows:
        when = datetime.fromisoformat(row["timestamp"])
        if row["result"].lower() == "failure":
            failures[row["user"]].append((when, row["src"]))
        elif row["result"].lower() == "success":
            successes[row["user"]].append((when, row["src"]))
    findings = []
    for user, attempts in failures.items():
        attempts.sort()
        for i in range(len(attempts)):
            burst = [a for a in attempts[i:]
                     if (a[0] - attempts[i][0]).total_seconds() <= window_minutes * 60]
            if len(burst) >= threshold:
                later_success = any(
                    s[0] >= burst[0][0] for s in successes.get(user, []))
                findings.append({
                    "user": user,
                    "failures_in_window": len(burst),
                    "sources": sorted({a[1] for a in burst}),
                    "severity": "CRITICAL" if later_success else "HIGH",
                    "success_after_burst": later_success,
                })
                break
    return findings


def main(argv):
    path = argv[1] if len(argv) > 1 else "sample_brute_force_logs.csv"
    findings = detect_brute_force(load_rows(path))
    if not findings:
        print("No brute-force bursts found.")
        return 0
    for f in findings:
        print(f"[{f['severity']}] {f['user']}: {f['failures_in_window']} failures "
              f"from {', '.join(f['sources'])}"
              + (" - SUCCESS after burst" if f["success_after_burst"] else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
