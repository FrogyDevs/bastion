
## Decisions (2026-11-29)
- No engine changes. One shared helper (`matches_any`, shell patterns) in `app/detect/base.py` for tenant allowlists.
- R05: UID 0 is reported even for ignored names; system users (UID < 1000) at low severity, switchable.
- R06: sudoers writes need auditd; dpkg writes are ignored by default.
- R07: auditd watches only /root/.ssh; every user is covered by the unknown-fingerprint signal (30-day history, 3 key logins). Reduced coverage without auditd is documented.
- R08: "bash -c" is not an interactive shell; sudo "N incorrect password attempts" counts N.
- Undo data in alert entities: user, uid, home, shell (R05); key fingerprint and type, file (R07).
