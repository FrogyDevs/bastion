# R08 Suspicious privilege use

- **Code:** `backend/app/detect/rules/r08_privilege_misuse.py`
- **MITRE ATT&CK:** T1548.003 Sudo and Sudo Caching, T1078.003 Local Accounts
- **Severity:** medium; high for "not in sudoers"
- **Events:** `sudo_command`, `sudo_auth_failed`, `sudo_password_required`, `sudo_not_in_sudoers`, `sudo_command_not_allowed`, `su`

Reports:

- a user **not in sudoers** trying sudo (often a compromised service account);
- at least `failures` (3) sudo or su authentication failures by one user in
  `window_minutes` (10), counting sudo's "N incorrect password attempts";
- sudo commands not allowed for the user;
- sudo straight into an interactive shell (`sudo bash`, `sudo su -`, `sudo -i`
  logs the shell as the command). `bash -c '...'` is not an interactive shell.

| Config | Default | |
|---|---|---|
| `failures`, `window_minutes` | 3, 10 | |
| `shells` | sh, bash, dash, zsh, ksh, fish, csh, tcsh, su | |
| `allow_shell_users` | none | admins who routinely open root shells, patterns |
| `ignore_users` | none | |

## Known limitations

- Benign: admins who work in root shells (tune with `allow_shell_users`) and
  forgotten passwords. Fixed windows can split a burst of failures in two.
