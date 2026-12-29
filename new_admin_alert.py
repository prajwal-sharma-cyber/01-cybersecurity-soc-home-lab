"""Alert on accounts added to privileged groups (Windows 4732-style CSV).

Adding a user to Domain Admins / Administrators is a classic persistence
and privilege-escalation step (ATT&CK T1098 Account Manipulation,
T1078.002 Valid Accounts: Domain Accounts). Every such change deserves a
ticket reference; changes outside business hours or by an unusual actor
escalate. Defensive detection over synthetic/lab logs only.

Usage: python new_admin_alert.py sample_group_changes.csv
CSV columns: timestamp,actor,target_user,group,change
(timestamp ISO-like 'YYYY-MM-DD HH:MM', change = added/removed)
"""
import csv, sys
from datetime import datetime

PRIVILEGED = {"domain admins", "enterprise admins", "administrators",
              "schema admins", "backup operators", "account operators"}

def analyse(rows, business_hours=(8, 18)):
    alerts = []
    for r in rows:
        if r.get("change", "").lower() != "added":
            continue
        if r.get("group", "").strip().lower() not in PRIVILEGED:
            continue
        try:
            hour = datetime.fromisoformat(r["timestamp"]).hour
        except (ValueError, KeyError):
            hour = None
        off_hours = hour is not None and not (business_hours[0] <= hour < business_hours[1])
        alerts.append({
            "timestamp": r.get("timestamp", ""), "actor": r.get("actor", ""),
            "target_user": r.get("target_user", ""), "group": r.get("group", ""),
            "level": "HIGH" if off_hours else "MEDIUM",
            "reason": "privileged group addition" + (" outside business hours" if off_hours else " - verify change ticket"),
        })
    return alerts

if __name__ == "__main__":
    with open(sys.argv[1] if len(sys.argv) > 1 else "sample_group_changes.csv", newline="") as fh:
        rows = list(csv.DictReader(fh))
    alerts = analyse(rows)
    if not alerts:
        print("No privileged group additions found.")
    for a in alerts:
        print(f"[{a['level']}] {a['timestamp']} {a['actor']} added {a['target_user']} "
              f"to {a['group']} - {a['reason']}")
