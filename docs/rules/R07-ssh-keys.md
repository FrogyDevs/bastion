# R07 SSH authorized key changed or unknown key used

- **Code:** `backend/app/detect/rules/r07_ssh_keys.py`
- **MITRE ATT&CK:** T1098.004 Account Manipulation: SSH Authorized Keys
- **Severity:** high (auditd write); medium (unknown key login)
- **Events:** `file_access` with auditd key `bastion_ssh_keys`; successful public-key `ssh_login` (30-day lookback)

Two signals:

1. **With auditd:** any write to an `authorized_keys` file under a watched
   directory (`/root/.ssh/`). Reports the owner, path, writing user and program.
2. **Without auditd, and for every user:** a public-key login with a key
   fingerprint not seen for that user in 30 days, once the user has at least
   `min_history_logins` (3) key logins. One alert per user and key. Entities
   keep the fingerprint and key type. WP-19 uses them to find the line to
   remove.

## Reduced coverage without auditd

Without auditd a key that is added but **never used** is not seen. A newly
added key is seen only at its first login, and only for users with enough
history. auditd watches only root's `~/.ssh` (auditd has no wildcard for every
home directory). Other users' key files are covered by signal 2.

## Known limitations

- The key line itself is not in any log. Only the fingerprint is known, so
  undo needs the server-side `authorized_keys` to match it.
- Benign: key rotation, new laptops, configuration management deploying keys.
  Tune with `ignore_users` and `ignore_exes`.
