# R06 Admin group membership or sudoers change

- **Code:** `backend/app/detect/rules/r06_admin_rights.py`
- **MITRE ATT&CK:** T1098 Account Manipulation, T1548.003 Sudo and Sudo Caching
- **Severity:** high
- **Events:** `group_member_added`; `file_access` with auditd key `bastion_sudoers`

Reports an account added to an admin group (`admin_groups`, default `sudo`,
`admin`, `wheel`, `root`) and every write to `/etc/sudoers` or
`/etc/sudoers.d/` (needs `enroll.sh --with-auditd`), with the writing user
(audit login uid) and program.

| Config | Default | |
|---|---|---|
| `admin_groups` | sudo, admin, wheel, root | |
| `ignore_users` | none | planned admins, patterns |
| `ignore_exes` | `/usr/bin/dpkg` | programs whose sudoers writes are expected, patterns |

## Known limitations

- Without auditd, sudoers changes are not seen at all. Group membership changes
  are only seen when made with `usermod`, `gpasswd` or `useradd -G`, not by
  editing `/etc/group`.
- Benign: onboarding a new admin and configuration management. Tune with
  `ignore_users` and `ignore_exes` (e.g. `/usr/bin/python3*` for Ansible).
