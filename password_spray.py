"""Password-spraying detector for authentication logs.

Brute force hammers ONE account with many passwords. Password spraying
(ATT&CK T1110.003) does the opposite: one common password tried against
MANY accounts, so no single account trips a lockout threshold. This
detector flags a source IP that fails against many distinct usernames
with only a few attempts each.

Input CSV columns: timestamp,username,src_ip,result
(result is "success" or "failed"). Synthetic data only.
"""
import csv
import sys
from collections import defaultdict


def load_logs(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def detect_password_spray(rows, min_users=8, max_attempts_per_user=3):
    failures = defaultdict(lambda: defaultdict(int))   # ip -> user -> count
    successes = defaultdict(set)                        # ip -> users
    for row in rows:
        ip, user = row["src_ip"].strip(), row["username"].strip()
        if row["result"].strip().lower() == "failed":
            failures[ip][user] += 1
        elif row["result"].strip().lower() == "success":
            successes[ip].add(user)

    findings = []
    for ip, users in sorted(failures.items()):
        sprayed = {u: c for u, c in users.items() if c <= max_attempts_per_user}
        if len(sprayed) >= min_users:
            findings.append({
                "src_ip": ip,
                "users_targeted": len(sprayed),
                "failed_attempts": sum(sprayed.values()),
                "success_after_spray": sorted(successes.get(ip, set()) & set(sprayed)),
                "severity": "Critical" if successes.get(ip, set()) & set(sprayed) else "High",
            })
    return findings


def main(argv=None):
    argv = argv or sys.argv[1:]
    path = argv[0] if argv else "sample_password_spray_logs.csv"
    findings = detect_password_spray(load_logs(path))
    if not findings:
        print("No password-spraying patterns found.")
        return 0
    for f in findings:
        print(f"[{f['severity']}] PASSWORD-SPRAY {f['src_ip']}: "
              f"{f['failed_attempts']} failures across {f['users_targeted']} users")
        for user in f["success_after_spray"]:
            print(f"  REVIEW: {user} logged in successfully from {f['src_ip']} "
                  f"after being sprayed - treat as possible compromise")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
