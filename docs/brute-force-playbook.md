# Brute-force logon playbook (T1110.001)

`brute_force.py` flags 10+ failed logons for one account inside 10 minutes;
a success after the burst escalates to CRITICAL.

## Response

1. Confirm the source: is it the user's normal device/location, or external?
2. If a success followed the burst, treat the account as possibly compromised:
   force a password reset, revoke sessions, and check MFA enrolments.
3. Look sideways: same source against other accounts suggests spraying
   (see `password_spray.py`); same account from many sources suggests a
   distributed attack.
4. Check what the account touched after the suspicious success.
5. Record the timeline in the incident report before closing the alert.

Sample data uses documentation IP ranges only.
