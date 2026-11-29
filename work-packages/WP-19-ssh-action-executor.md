# WP-19 SSH action executor and bastion-action, with undo and dry-run
Milestone: M4 · Depends on: WP-18, WP-05 · Size: L

## Goal
Safely execute approved actions on customer servers, and undo them where possible.

## Actions
Block source IP · kill a user's sessions · lock user account · remove an SSH authorized key · disable a systemd unit / remove a cron entry · (optional) quarantine host

## Deliverables
- `server-kit/bastion-action`: the only program the `bastion` key may run (forced command). Reads `SSH_ORIGINAL_COMMAND`, accepts only fixed action IDs with strictly validated arguments (IP, user name, key fingerprint, unit name), no shell, no free text; prints a JSON result; supports `--dry-run`
- Sudo rules (`/etc/sudoers.d/bastion`) allowing only the exact commands the actions need; install/uninstall script that is run only when response is enabled
- Executor: takes only an approved, policy-checked action record; SSH with per-tenant key (encrypted at rest), pinned host key from enrollment, timeouts; never sends anything but a fixed action command line
- Pre-action snapshot stored (key line, unit file, cron line, account state, nftables entry)
- Undo per action where defined; dry-run mode that logs what would happen
- Result recording: success, failure, partial; idempotent retries
- Tests with a mocked SSH executor, and `bastion-action` tests inside disposable Debian and Ubuntu containers; a manual test checklist for a real test VM

## Acceptance criteria
- Executor refuses anything without an approved record and passing policy check
- `bastion-action` rejects unknown actions, extra arguments and injection attempts (tested)
- Undo restores the stored state in container tests
- Failures never leave an action marked "done"
- Everything audited

## Out of scope
Approval UI, notifications.
