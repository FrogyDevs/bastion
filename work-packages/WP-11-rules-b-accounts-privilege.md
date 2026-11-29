# WP-11 Rules B: accounts, keys and privilege
Milestone: M2 · Depends on: WP-09 · Size: M

## Goal
Detect attackers creating footholds and gaining root.

## Rules
5. New local user, or a second UID 0 account
6. User added to `sudo`/admin group, or sudoers changed
7. SSH `authorized_keys` changed (auditd file watch, or key-based login with an unknown key fingerprint)
8. Suspicious privilege use (sudo/su failures, "user NOT in sudoers", sudo to an interactive shell)

## Deliverables
Per rule: implementation, MITRE mapping, config, unit tests (positive + benign), doc in `/docs/rules/`. Alert evidence stores what WP-19 needs for undo (user name, key fingerprint and line when known). Rule 7 documents its reduced coverage without auditd.

## Acceptance criteria
- At least 3 positive and 3 benign cases per rule
- Benign admin work (planned user creation, configuration-management runs) can be tuned out per tenant
- No engine changes required

## Out of scope
Locking users or removing keys (WP-19).
