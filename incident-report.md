# Simulated Authentication Incident Report

## Incident Summary

A simulated authentication log review identified repeated failed login attempts from the same source IP address, followed by a successful login for the same account.

## Severity

**Medium — requires investigation**

This is a learning scenario, not evidence of a real compromise.

## Indicators

- Four consecutive failed login attempts.
- The attempts originated from the same synthetic source IP.
- A successful login followed the failed attempts.

## Possible Explanation

The activity could represent:

- A user repeatedly entering an incorrect password.
- Password-spraying or brute-force behaviour.
- An automated authentication attempt.

Additional evidence would be required before confirming malicious activity.

## Recommended Response

1. Verify the user's activity.
2. Review authentication history.
3. Check whether other accounts were targeted.
4. Consider temporary account protection if malicious activity is confirmed.
5. Review MFA coverage.
6. Continue monitoring the source.

## Lessons Learned

Authentication logs can provide useful early indicators of account compromise. A SOC analyst should correlate multiple events before deciding that an alert represents a confirmed incident.
