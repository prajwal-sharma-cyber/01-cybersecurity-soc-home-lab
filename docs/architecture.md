# Architecture

```mermaid
flowchart TD
    subgraph Sources
      A[sample_authentication_logs.csv]
      B[sample_password_spray_logs.csv]
    end
    A --> C[log_analyser.py<br/>brute force · success-after-failure · off-hours]
    B --> D[password_spray.py<br/>many users, few tries each]
    C & D --> E[Alerts with ATT&CK technique]
    E --> F[Triage: severity, blast radius, next action]
    F --> G[Incident walkthrough + recommendations]
```

Design choices: standard-library Python (runs anywhere), CSV in / plain-text out (easy to audit), thresholds stated in code and docs (no magic), synthetic RFC 5737 IPs only, pytest tests for the spraying detector.
