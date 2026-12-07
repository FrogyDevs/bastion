# R05 New local user or second UID 0 account

- **Code:** `backend/app/detect/rules/r05_new_user.py`
- **MITRE ATT&CK:** T1136.001 Create Account: Local Account, T1098 Account Manipulation
- **Severity:** medium for regular users; critical for UID 0; low for system users (UID < 1000)
- **Events:** `user_created`, `user_changed` (shadow-utils logs: useradd, usermod); `sudo_command` writing an account file

| Config | Default | |
|---|---|---|
| `ignore_users` | none | planned accounts, shell patterns (`svc-*`, `deploy`) |
| `report_system_users` | true | report UID 1-999 (package installs create them) at low severity |
| `first_regular_uid` | 1000 | |

A UID 0 account other than `root` (new, or changed with `usermod -u 0`) is
always reported, even when the name matches `ignore_users`. Entities keep the
user name, UID, home and shell, which the WP-19 lock action needs.

## Edits made with sudo (no auditd needed)

sudo logs the full command line. A command that writes `/etc/passwd` or
`/etc/shadow` (`echo … >> /etc/passwd`, `tee`, `sed -i`, `cp`, `dd of=`,
`vipw`) is reported: **critical** when the command text holds a passwd entry
with UID 0 (`svc:x:0:0:…`), otherwise **high** (kind `account_file_edit`). The
command line is read as text only (`app/detect/commands.py`), never run.

## Known limitations

- Accounts added by editing `/etc/passwd` from a root shell (not through sudo)
  produce no shadow-utils or sudo log.
  With auditd the write shows as `file_access` (key `bastion_identity`) but is
  not alerted by this rule.
- Benign: planned user creation and configuration-management runs. Tune with
  `ignore_users`.
