# Cybersecurity SOC Home Lab — Flagship Project

![python](https://img.shields.io/badge/python-3.10%2B-blue) ![data](https://img.shields.io/badge/data-synthetic%20only-green) ![focus](https://img.shields.io/badge/focus-SOC%20triage-orange)

**A small, working Security Operations Centre (SOC) in a repository.** Synthetic authentication logs go in; detections, a triaged incident, and an analyst write-up come out — the same loop a tier-1 SOC analyst runs on a real queue, built so every step can be read, run and tested.

> Synthetic data only (RFC 5737 documentation IPs). No real credentials, systems or personal data.

## How to access this project

**Who it's for:** Aspiring SOC analysts, IT support staff moving into security, and hiring managers reviewing hands-on triage skills.

**You need:** Python 3.10+; synthetic sample logs included (pytest only for tests).

1. Open the repository on GitHub and read this README top to bottom — the sample output below shows what you should see.
2. Clone it and run the included synthetic sample (no real data needed):

```bash
git clone https://github.com/prajwal-sharma-cyber/01-cybersecurity-soc-home-lab.git
cd 01-cybersecurity-soc-home-lab
python log_analyser.py
python password_spray.py sample_password_spray_logs.csv
python brute_force.py sample_brute_force_logs.csv
```

3. Compare your terminal output with **Sample output** below, then explore the linked `docs/` guides and run the tests (`python -m pytest -q` where tests are included).

## Architecture

```mermaid
flowchart LR
    A[Synthetic auth logs<br/>CSV] --> B[Normalise events<br/>user · IP · time · result]
    B --> C{Detections}
    C --> D[Brute force<br/>T1110.001]
    C --> E[Password spraying<br/>T1110.003]
    C --> F[Success after failures<br/>T1078]
    C --> G[Off-hours access<br/>T1078]
    D & E & F & G --> H[Severity + triage<br/>what / so what / now what]
    H --> I[Incident report<br/>docs/incident-walkthrough.md]
    H --> J[Containment + prevention<br/>recommendations]
```

## Start here (2 minutes)

```bash
git clone https://github.com/prajwal-sharma-cyber/01-cybersecurity-soc-home-lab.git
cd 01-cybersecurity-soc-home-lab
python log_analyser.py
python password_spray.py sample_password_spray_logs.csv
python -m pytest test_password_spray.py -q
```

Then read the end-to-end story: **[docs/incident-walkthrough.md](docs/incident-walkthrough.md)** — one alert followed from raw log line to containment decision.

## Sample output

```text
=== SOC LOG ANALYSIS ===

Failed login attempts by IP:
  198.51.100.23: 5

Potentially suspicious IP addresses:
  ALERT: 198.51.100.23 generated 5 failed login attempts

Successful logins following suspicious activity:
  REVIEW: alex logged in successfully from 198.51.100.23 at ...
```

## Detections → MITRE ATT&CK

| Detection | Logic | Technique | Tactic | First analyst action |
|---|---|---|---|---|
| Repeated failed logins, one IP | ≥5 failures / source | T1110.001 Password Guessing | Credential Access | Check target accounts, block/rate-limit source |
| Password spraying | 1 IP, 8+ users, few tries each | T1110.003 Password Spraying | Credential Access | Force reset exposed accounts, check for any success |
| Success after repeated failures | success follows failure burst | T1078 Valid Accounts | Persistence / Defense Evasion | Treat as possible compromise until user confirms |
| Off-hours access | success outside business hours | T1078 Valid Accounts | Persistence | Verify with user/manager, review session activity |

Full mapping with next steps: [docs/attack-mapping.md](docs/attack-mapping.md) · Spraying rule: [docs/password-spray.md](docs/password-spray.md)

## How I triage (the workflow this lab practises)

1. **Collect & normalise** — user, source IP, timestamp, result.
2. **Detect** — thresholds + correlation (a success *after* failures matters more than either alone).
3. **Triage** — what happened, so what (blast radius), now what (next action + SLA).
4. **Contain** — disable/reset, block source, revoke sessions — in that order, evidence first.
5. **Document** — timeline, indicators, decision, prevention. If it isn't written, it didn't happen.

## What this demonstrates

Log analysis · detection logic · MITRE ATT&CK mapping · incident triage & documentation · Python automation with tests · honest severity reasoning.

## Roadmap
- [x] Brute-force, spraying, success-after-failure, off-hours detections
- [x] ATT&CK mapping + incident walkthrough
- [ ] Wazuh SIEM integration with the same rules
- [ ] Windows Security event (4624/4625) input

## Author
Prajwal Sharma — Master of Computing (Cyber Security), Southern Cross University (Dec 2026) · Melbourne · [LinkedIn](https://www.linkedin.com/in/prajwal-sharma-503435175)

## Brute-force detector

`brute_force.py` flags 10+ failed logons for one account inside 10 minutes
(ATT&CK T1110.001), escalating to CRITICAL when a success follows the burst.
It complements the password-spraying detector: spray = one password, many
accounts; brute force = many passwords, one account. Playbook:
[`docs/brute-force-playbook.md`](docs/brute-force-playbook.md).

```bash
python brute_force.py sample_brute_force_logs.csv
python -m pytest test_brute_force.py
```

## Privileged group addition detector

`new_admin_alert.py` flags accounts added to Domain Admins and other
privileged groups (ATT&CK T1098), escalating off-hours changes to HIGH.
Playbook: [`docs/new-admin-playbook.md`](docs/new-admin-playbook.md).

```bash
python new_admin_alert.py sample_group_changes.csv
python -m pytest test_new_admin_alert.py
```

## Scheduled-task persistence detector

`scheduled_task_detector.py` flags scheduled-task creation (`schtasks
/create`, event 4698) that runs from Temp/AppData, uses encoded/hidden
PowerShell or a download cradle (ATT&CK T1053.005); clean tasks are listed
as LOW review items. Playbook:
[`docs/scheduled-task-playbook.md`](docs/scheduled-task-playbook.md).

```bash
python scheduled_task_detector.py sample_scheduled_tasks.csv
python -m pytest test_scheduled_task_detector.py
```
Sample output: `HIGH user-writable-path (MITRE T1053.005): WS-14,alice,"schtasks /create /tn UpdateCheck ..."`
