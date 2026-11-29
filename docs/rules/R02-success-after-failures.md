# R02 SSH login after repeated failures

- **Code:** `backend/app/detect/rules/r02_success_after_failures.py`
- **MITRE ATT&CK:** T1110 Brute Force, T1078 Valid Accounts
- **Severity:** high; critical when the account is `root`
- **Events:** `ssh_login` (success and failure)

Alerts on each successful SSH login whose source address had at least
`failures` (default 5) failed logins in the `window_minutes` (default 30)
before it, for any account. `entities.failures_same_user` tells a guessed
password (same account) from a spray that found a different account.
Failures logged in the same second as the success count too (ordered by time,
then arrival).

## Known limitations

- Benign: an admin who mistypes their password 5+ times, or several people
  behind one NAT address. Raise `failures`, or add the office or VPN network to
  `ignore_src`.
- A successful login from a *different* address than the failures is not
  linked. R01 still reports the attack itself.
