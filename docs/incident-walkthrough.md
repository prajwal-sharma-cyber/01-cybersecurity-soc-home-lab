# Incident walkthrough: brute force → successful login

One alert, end to end, using this lab's synthetic data. This is how I would work it on a SOC queue.

## 1. The alert
`log_analyser.py` flags **198.51.100.23** with 5 failed logins, then a **successful login for `alex` from the same IP**. Either event alone is noise; together they are a possible account compromise (T1110.001 → T1078).

## 2. Triage questions (in order)
1. Is `alex` a real, enabled account? Privileged? Dormant?
2. Did the success come from a known location/device for this user, or only from the attacking IP?
3. What happened *after* login — password/MFA change, new session, data access, privilege change?
4. Are other accounts targeted from 198.51.100.23 (spraying) or only `alex` (targeted guessing)?
5. Is the source still active?

## 3. Severity call
**HIGH** until the user confirms the login: a success after a failure burst is treated as compromise, not as "probably fine". It becomes CRITICAL if the account is privileged or post-login changes are found.

## 4. Containment (evidence first)
1. Preserve logs/session records before changing anything.
2. Revoke active sessions for `alex`; force password reset + MFA re-check.
3. Block/rate-limit 198.51.100.23 at the edge; hunt the IP across all accounts and systems.
4. Review everything the account touched since the suspicious success.

## 5. Eradicate & recover
Confirm no persistence (new accounts, keys, forwarding rules, MFA changes), re-enable with a fresh credential, watch the account closely for 7 days.

## 6. Prevention
MFA everywhere, lockout/rate-limiting tuned so spraying is caught, alert on success-after-failures (not just failures), and geo-velocity checks — see the companion [impossible-travel-detector](https://github.com/prajwal-sharma-cyber/impossible-travel-detector) and [mfa-fatigue-detector](https://github.com/prajwal-sharma-cyber/mfa-fatigue-detector).

## 7. Ticket write-up (what I'd hand over)
> 02:11 — 5 failed logins for `alex` from 198.51.100.23, followed by success from same IP. Treated as possible compromise (T1078). Sessions revoked, password reset forced, source blocked, IP hunted across accounts (no other successes). User contacted to confirm. Monitoring account 7 days. Prevention: MFA + success-after-failure alerting recommended.
