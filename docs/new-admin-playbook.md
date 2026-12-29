# Privileged group addition playbook

`new_admin_alert.py` flags accounts added to privileged groups
(Domain Admins, Enterprise Admins, Administrators, Schema Admins, Backup
Operators, Account Operators) in a Windows 4732-style CSV export —
ATT&CK T1098 Account Manipulation. Additions outside 08:00–18:00 are HIGH;
in-hours additions are MEDIUM and still need a change-ticket check.

## How to access / run

```bash
git clone https://github.com/prajwal-sharma-cyber/01-cybersecurity-soc-home-lab
cd 01-cybersecurity-soc-home-lab
python new_admin_alert.py sample_group_changes.csv
python -m pytest test_new_admin_alert.py
```

Sample output:

```text
[MEDIUM] 2026-12-29 10:15 admin.jdoe added svc_backup to Backup Operators - privileged group addition - verify change ticket
[HIGH] 2026-12-29 02:30 unknown_admin added temp_user to Domain Admins - privileged group addition outside business hours
```

## Triage steps

1. Match actor + target to an approved change ticket; no ticket = incident.
2. Check the actor account's recent logons (impossible travel? MFA fatigue?).
3. Review what the new member did after the change (logons, GPO edits).
4. If unauthorised: remove from group, disable/reset both accounts, preserve logs.
All sample data is synthetic.
