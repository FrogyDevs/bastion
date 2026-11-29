# R01 SSH brute force / password spray

- **Code:** `backend/app/detect/rules/r01_ssh_brute_force.py`
- **MITRE ATT&CK:** T1110.001 Password Guessing, T1110.003 Password Spraying
- **Severity:** medium; high when the address hits several servers or makes 10x the threshold
- **Events:** failed `ssh_login`, `ssh_invalid_user` (sshd)

Groups failures by source address in fixed windows and alerts when one of:

| Config | Default | Fires when |
|---|---|---|
| `attempts` | 20 | at least this many failed attempts in the window |
| `spray_users` | 5 | at least this many distinct accounts tried |
| `spray_servers` | 3 | at least this many servers of the tenant tried |
| `window_minutes` | 10 | window length (1-60) |
| `ignore_src` | none | networks never reported, e.g. `["192.0.2.0/24"]` |

One attempt against a non-existent account produces both "Invalid user" and
"Failed password for invalid user". The rule counts the larger of the two, not
their sum. One alert per address and window. A continuing attack grows the
alert's count and evidence.

## Known limitations

- Fixed windows: a burst split across a window boundary is counted in two
  halves, and a slow attack under the threshold per window is not reported.
- Key-only servers (`PasswordAuthentication no`) log no "Failed password".
  Probes then show only as "Invalid user" for unknown accounts.
- Benign: vulnerability scanners and monitoring probes (add them to
  `ignore_src`), and users behind one NAT address mistyping passwords many times.
