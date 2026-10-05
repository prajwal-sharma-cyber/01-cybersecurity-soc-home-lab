# Cybersecurity SOC Home Lab

A beginner-friendly Security Operations Centre (SOC) simulation focused on authentication-log analysis, suspicious activity detection, investigation and incident documentation.

> **Important:** This project uses synthetic sample logs created for learning. No real user credentials, systems or personal data are included.

## Objectives

- Analyse authentication and security-event logs.
- Identify suspicious login behaviour.
- Detect repeated failed authentication attempts.
- Investigate unusual access patterns.
- Produce a simple incident report.
- Demonstrate a basic SOC investigation workflow.

## Security Workflow

1. Collect logs
2. Normalise and inspect events
3. Identify suspicious indicators
4. Investigate related events
5. Assess severity
6. Document findings
7. Recommend containment and prevention controls

## Technologies

- Python
- CSV
- Log analysis
- Incident response concepts
- Security monitoring concepts

## Project Structure

```text
01-cybersecurity-soc-home-lab/
├── README.md
├── data/
│   └── sample_authentication_logs.csv
├── scripts/
│   └── log_analyser.py
├── reports/
│   └── incident-report.md
└── docs/
    └── investigation-workflow.md
```

## Example Detection Logic

The Python script flags:

- Multiple failed logins from the same IP.
- Successful login following repeated failures.
- Access outside normal business hours.

## Learning Outcomes

This project demonstrates foundational skills in security monitoring, log analysis, Python automation, incident investigation and security documentation.

## Future Improvements

- Add a dashboard.
- Add more log sources.
- Create additional detection rules.
- Map detections to MITRE ATT&CK techniques.
- Integrate a SIEM such as Wazuh in a future lab.
