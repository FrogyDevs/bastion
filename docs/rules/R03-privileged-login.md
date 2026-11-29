# R03 Root, service or disabled account login

- **Code:** `backend/app/detect/rules/r03_privileged_login.py`
- **MITRE ATT&CK:** T1078.003 Valid Accounts: Local Accounts, T1021.004 Remote Services: SSH
- **Severity:** high; critical for a disabled account
- **Events:** successful `ssh_login`; `user_locked`, `user_unlocked`, `user_deleted`, `user_created` (30-day lookback)

Reports each successful SSH login that is:

- as `root`, unless from `allow_root_from` (e.g. an admin jump host network);
- as a service account (`service_accounts`, a list of common Debian/Ubuntu and
  application accounts, plus names starting with `_` or `systemd-`);
- as an account locked or deleted on that server within the last 30 days and
  not unlocked or re-created since. A key-based login still works after
  `usermod -L`.

`allow_users` (default `bastion`, Bastion's own executor account) is never
reported. Only logins within `report_within_hours` (24) are reported, so a
first deployment doesn't raise a month of old logins.

## Known limitations

- Benign: configuration management (Ansible, backup jobs) that logs in as root.
  Put its network in `allow_root_from`.
- Locks done before the lookback, or without a log line (editing
  `/etc/shadow` directly), are not known. Accounts are known by name only:
  system accounts with unusual names are not recognised.
