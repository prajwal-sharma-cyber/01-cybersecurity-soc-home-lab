# ATT&CK mapping and analyst next steps

| Detection in this lab | ATT&CK | First analyst actions |
|---|---|---|
| >=3 failed logins from one source IP | T1110.001 Password Guessing | Identify targeted accounts; check if the IP is known/NAT; look for the same IP against other services |
| Successful login after repeated failures | T1078 Valid Accounts | Treat as possible compromise: contact the user, check MFA enrolment, review session activity, consider password reset + session revocation |
| Off-hours successful login | T1078 Valid Accounts | Compare with the user's normal pattern and roster before escalating; shift workers legitimately log in at night |

Escalation rule of thumb: a success-after-failures alert is investigated
first, every time — it is the difference between an attempt and a breach.
