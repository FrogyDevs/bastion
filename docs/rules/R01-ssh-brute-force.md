# R01 SSH brute force / password spray

- **Code:** `backend/app/detect/rules/r01_ssh_brute_force.py`
- **MITRE ATT&CK:** T1110.001 Password Guessing, T1110.003 Password Spraying
- **Severity:** medium; high when one address hits several servers or makes 10x the threshold, or when one account is tried from 9+ addresses
- **Events:** failed `ssh_login`, `ssh_invalid_user` (sshd); 25-hour lookback

Four counts, each in fixed windows:

| Count | Config | Default | Fires when |
|---|---|---|---|
| per address, burst | `attempts` | 10 | this many failed attempts from one address in `window_minutes` |
| | `spray_users` | 5 | this many distinct accounts tried from one address |
| | `spray_servers` | 3 | this many servers of the tenant tried from one address |
| | `window_minutes` | 10 | window length (1-60) |
| per address, slow | `hour_attempts` | 30 | this many failed attempts from one address in a clock hour |
| | `day_attempts` | 20 | this many in a UTC day |
| per account, distributed | `account_attempts` | 10 | this many failed attempts on one existing account of one server in the window… |
| | `account_sources` | 3 | …from at least this many addresses |
| | `account_ignore_users` | `root` | accounts left out of the distributed count |
| all | `ignore_src` | none | networks never reported, e.g. `["192.0.2.0/24"]` |

One attempt against a non-existent account produces both "Invalid user" and
"Failed password for invalid user". The rule counts the larger of the two, not
their sum. One alert per address (or account) and window. A continuing attack
grows the alert's count and evidence. The slow counts skip addresses whose
attempts are already in a burst alert, so one attack is reported once.

The distributed count only uses accounts that exist (sshd says "invalid user"
for the others) and leaves out `root`: internet-facing servers see single root
attempts from botnets all day, and any root login is reported by R03 anyway.
Its alert has no single `src_ip` but `src_ips` (up to 50) and `source_count`;
each listed address becomes a block target of the proposal.

The slow and distributed counts close F4 of the 2026-12-06 attack simulation
(docs/attack-scenarios.md): 15 tries in a burst and 5 addresses x 5 tries on
one account both went unseen.

## Known limitations

- Windows are fixed, but per-address bursts are counted on two grids half a
  window apart, so a burst shorter than 5 minutes always falls whole into one
  window (A12 of the 2026-12-07 live run). A burst that grows across runs can
  then get one alert per grid. Longer bursts split by a boundary are counted in two
  halves; the hour and day counts catch what the 10-minute window misses.
- An attacker with many addresses who stays under 3 tries per account per
  10 minutes and under 20 per address per day is not reported.
- Key-only servers (`PasswordAuthentication no`) log no "Failed password".
  Probes then show only as "Invalid user" for unknown accounts.
- Benign: vulnerability scanners and monitoring probes (add them to
  `ignore_src`), and users behind one NAT address mistyping passwords many
  times. Several office users locked out on one shared account from different
  addresses can trip the distributed count.
