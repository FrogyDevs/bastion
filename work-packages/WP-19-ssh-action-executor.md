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

## Decisions (2026-11-30)
- Agreed with the user: the system OpenSSH client (argument list, no shell, `-F /dev/null`), not paramiko; `bastion-action` in Python 3 stdlib; the host key is pinned from enrollment (`enroll.sh` sends it with the single-use token), and the admin can set or replace it with `server ssh`.
- One program on the server: `bastion-action` is both the forced command (runs as `bastion`, validates) and the root part (`sudo bastion-action --root …`, validates again). The separate helpers planned in WP-18 (bastion-keys, bastion-quarantine, bastion-isolate) are folded into it, so there is one validation implementation. The sudoers file allows only that program, with regular expressions per action. This needs sudo 1.9.10+, so response actions require Debian 12+ or Ubuntu 24.04+; log forwarding still works on older releases.
- Undo state stays on the server (`/var/lib/bastion`, root 0700), never sent as input. Bastion stores a redacted snapshot for people to read.
- unlock_user restores the earlier lock state and expiry instead of always unlocking, so an account an admin had locked stays locked.
- disable_unit quarantines a unit file from `/etc/systemd/system` before masking (`systemctl mask` refuses otherwise). ssh, rsyslog, cron, dbus, networking, nftables, `systemd-*` and `bastion-*` units are protected, on the server and in the backend schema.
- Isolation always allows loopback, DHCP and IPv6 neighbour discovery as well as the `--allow` networks, and survives reboots (as do blocks) through `bastion-firewall.service`.
- Undo is allowed only for done or partial runs (undoing a noop could revert someone else's change), at most once per run, and goes through policy like any action. Undo still needs response on and dry-run off.
- `ActionRun` is the execution record. `approve()` plus `actions approve` in the CLI is the minimal approval path; WP-20 adds the proposal state machine, expiry and second approver on top.
- Container tests run systemd in a disposable container without `--privileged` (cgroup remounted read-write with CAP_SYS_ADMIN, its own network namespace). They are opt in locally (`BASTION_CONTAINER_TESTS=1`) and always run in CI.
