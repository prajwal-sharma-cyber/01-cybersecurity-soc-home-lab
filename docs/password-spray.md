# Password spraying detection

`password_spray.py` complements the brute-force check in
`log_analyser.py`. Brute force tries many passwords against one
account; spraying (ATT&CK T1110.003) tries one or two common passwords
against many accounts, staying under per-account lockout thresholds.

## Rule

Flag a source IP with failures against at least 8 distinct usernames
and no more than 3 failures per username. A successful login from that
IP for a sprayed account raises severity to Critical - treat it as a
possible compromise until the user confirms the login.

## Analyst next steps

1. Confirm whether any sprayed account succeeded; force a password
   reset and revoke sessions for those accounts.
2. Check MFA enrolment and recent MFA prompts for targeted users.
3. Block or rate-limit the source IP at the identity provider / WAF.
4. Hunt for the same IP against VPN, webmail and other portals.
5. Review password policy: ban common passwords (NIST SP 800-63B)
   and require MFA, which blunts spraying even when a password hits.

```bash
python password_spray.py sample_password_spray_logs.csv
python -m pytest test_password_spray.py -q
```

All usernames and addresses in the sample are synthetic.
