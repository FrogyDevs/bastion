# Server-side permissions

What the `bastion` account on a monitored server may do, and why. Nothing of
this exists on a server until an admin runs `server-kit/install-response.sh`
there; log forwarding (`enroll.sh`) needs none of it.

Requirements: Debian 12+ or Ubuntu 24.04+ (sudo 1.9.10 or newer, for regular
expressions in sudoers), python3, nftables, openssh-server. The installer
refuses older sudo versions. Log forwarding still works on older systems.

## The account and its key

| What | Where | Why |
|------|-------|-----|
| System account `bastion` | `/etc/passwd`, password `*` (no password login), shell `/bin/sh` | sshd needs a shell to run the forced command; no password can ever be used. |
| Bastion's public key | `/var/lib/bastion-home/.ssh/authorized_keys`, root-owned 0644 | Options `restrict` (no PTY, no forwarding, no agent, no X11, no user rc) and `command="/usr/local/lib/bastion/bastion-action"`, optionally `from="<networks>"`. Root owns the file, so the account cannot change its own options. |
| `bastion-action` | `/usr/local/lib/bastion/bastion-action`, root-owned 0755 | The forced command. Whatever the client sends arrives as `SSH_ORIGINAL_COMMAND`; nothing else can run. |
| Sudo rules | `/etc/sudoers.d/bastion`, 0440, checked with `visudo -c` | Only `bastion-action --root <action> [--dry-run] <args>` with the argument patterns below. No shell, no other program. |
| Allowed networks | `/etc/bastion/response.json`, root-owned 0644 | Bastion's own address and the admin networks (`--allow`): never blocked, and still reachable while the server is isolated. |
| Undo state | `/var/lib/bastion`, root 0700 | Account state before locking, removed key lines, quarantined cron and unit files, blocked addresses, isolation flag. Never sent back as input. |
| Firewall table after reboot | `bastion-firewall.service` (`bastion-action --boot`, run by systemd as root) | Recreates the `inet bastion` table with blocked addresses and isolation. Not reachable over SSH or sudo. |

## What a request has to get through

1. **sshd**: the key must match, `from=` (if set) must match, and the forced
   command replaces whatever was asked.
2. **bastion-action as `bastion`**: the line is at most 512 printable ASCII
   characters with single spaces (no shell, no quoting). Every token must match
   `[A-Za-z0-9_.:@/+$=-]+`. The first token must be a known action, and the
   number of arguments must match exactly. Each argument goes through its own
   validator (user name, IP address, fingerprint, cron path or unit name),
   arguments may not start with `-`, and protected accounts and units are
   refused. Then it runs `sudo -n` on itself; the shell is never involved.
3. **sudo**: the regular expressions in `/etc/sudoers.d/bastion` allow the
   same shapes again (for example
   `^--root (block_ip|unblock_ip)( --dry-run)? [0-9a-fA-F.:]{2,45}$`).
4. **bastion-action as root**: everything is validated a third time. The
   allowed networks are checked, and file operations refuse symlinks and
   foreign owners (`O_NOFOLLOW`, directory file descriptors).

## Actions and what runs as root

| Action | Runs as root | Why |
|--------|--------------|-----|
| block_ip / unblock_ip | `nft add\|delete element inet bastion blocked_v4\|blocked_v6 { <ip> }` | Drop traffic from and to one address. Bastion's own table, so ufw, iptables and the customer's nftables rules are never touched. Loopback, link-local, multicast and the allowed networks are refused. |
| lock_user | `usermod --lock --expiredate 1 <user>` | Lock the password and expire the account, so new logins (by key as well) fail. The earlier lock state and expiry are saved. |
| unlock_user | `usermod --unlock <user>` (only if it was unlocked before), `usermod --expiredate <earlier value> <user>` | Puts the account back exactly as it was. An account that an admin had locked stays locked. |
| kill_sessions | `loginctl terminate-user <user>` | End the account's login sessions. Cannot be undone, so it needs confirmation. |
| remove_ssh_key / restore_ssh_key | rewrites `~<user>/.ssh/authorized_keys` atomically (same owner and mode) | Removes every line with that SHA256 fingerprint and keeps them in `/var/lib/bastion/keys`. Restore appends them again. Symlinked files or directories, and foreign owners, are refused. |
| disable_cron / restore_cron | moves the file to `/var/lib/bastion/quarantine` and back | Only `/etc/cron.d/<name>` or `/var/spool/cron/crontabs/<user>`. The owner, group, mode and content come back exactly. |
| disable_unit | `systemctl disable --now <unit>`, `systemctl mask <unit>` | Stop a service and keep it from starting again. A unit file in `/etc/systemd/system` is quarantined first, because `mask` refuses while it is there. ssh, rsyslog, cron, dbus, networking, nftables, `systemd-*` and `bastion-*` units are refused. |
| restore_unit | `systemctl unmask <unit>`, restores a quarantined unit file, `systemctl daemon-reload`, `systemctl enable` / `start` (only if it was enabled / running before) | Undo of disable_unit. |
| isolate_server / release_server | `nft -f -` adds `iso_in` / `iso_out` chains (policy drop) to `inet bastion`; release deletes them | Drop all traffic except loopback, DHCP, IPv6 neighbour discovery and the allowed networks. Refused when no allowed networks are configured. |

`ping` needs no privileges: it returns the version and action list.

Installing creates the system account `bastion`, so detection raises one R05
("new system user") alert at that moment. That is expected; the account is
protected, so no proposed action ever touches it.

Every request prints one line of JSON (`status` done, noop, dry_run, partial,
failed or rejected; `before`, `after`, `message`). The exit code is 0
(done/noop/dry_run), 1 (failed), 2 (rejected) or 3 (partial). sudo logs every
call to the server's auth log, so the forwarded logs show each action too.

## Removing it

`sh install-response.sh --uninstall` removes the account, the key, the sudo
rules, the helper, the firewall table and the service. It refuses while undo
state is still saved (a locked account, a removed key, a quarantined file),
because deleting it would make those actions impossible to undo. `--force`
deletes the state anyway.
