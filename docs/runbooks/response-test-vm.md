# Manual test: response actions on a dedicated test VM

Only on a VM that exists for this purpose (a fresh Debian 12 or Ubuntu 24.04
install with no customer data), and only when explicitly agreed. Never on a
customer or production server. Keep a console (hypervisor or serial) open the
whole time, in case isolation goes wrong.

## Setup

1. Enroll the VM normally (`server add`, `server enroll`, run `enroll.sh`).
   Check that `server.enrolled` in the audit log shows an `ssh_host_key`
   fingerprint that matches `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`
   on the VM.
2. `server ssh --tenant t --name vm1 --host <vm address>`.
3. `tenant executor-key --tenant t`, then on the VM, as root:
   `sh install-response.sh --public-key "<key>" --allow <bastion address>/32 --allow <your admin net>`.
   Check that the host key fingerprint it prints matches step 1.
4. `tenant response --tenant t --enable --soc-networks <bastion address>/32` (dry-run stays on).
5. On the VM: create a test user `mallory` with a password and an SSH key,
   `/etc/cron.d/test-evil`, and `/etc/systemd/system/test-evil.service`
   (enabled and running). Note `getent shadow mallory`, the authorized_keys file
   and `sha256sum` of the cron and unit files.

## Checklist

Trigger an incident (for example failed logins for `mallory` from a second
machine), then for each proposal run `proposals approve --id ID --as EMAIL --execute` (add an admin first with `user add`) and check:

- [ ] Dry-run: the status is `dry_run`, nothing changed on the VM (shadow,
  files and `nft list table inet bastion` are unchanged).
- [ ] `tenant response --dry-run off`, then each action:
  - [ ] block_ip: the second machine can no longer connect; `nft list set inet bastion blocked_v4` lists it; undo restores access.
  - [ ] lock_user: `mallory` can't log in (password or key); undo, and `getent shadow mallory` is identical to before.
  - [ ] kill_sessions (with `--confirm`): an open `mallory` SSH session is closed.
  - [ ] remove_ssh_key: that key no longer works and the others do; undo puts the line back.
  - [ ] disable_cron / disable_unit: the file is gone or masked, and the service is stopped; undo restores the hash, owner, mode and running state.
  - [ ] isolate_server (with `--confirm`): Bastion and your admin network can still SSH in, and everything else is cut off (test from the second machine); release restores it.
- [ ] Reboot the VM while an address is blocked and while it is isolated: both are back after the boot.
- [ ] Changed host key: regenerate the VM's host keys; the next action fails with an SSH host key error, and nothing runs on the VM.
- [ ] From the VM's point of view: `journalctl -t sudo` shows each `bastion-action --root …` call; `ssh -i <executor key> bastion@vm` with no command, or with `id`, is rejected.
- [ ] The audit log shows approved, started (exact command line), executed or failed, and undone for each action, and `verify_chain` reports the chain intact (CLI in WP-23).
- [ ] `install-response.sh --uninstall` refuses while state is pending, and
  succeeds after undoing; afterwards there is no `bastion` user, no sudoers
  file and no `inet bastion` table.

Record the date, the OS versions, any failures and the Bastion commit in the pilot notes.
