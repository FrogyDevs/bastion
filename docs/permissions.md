# Server-side permissions

What the `bastion` account on a monitored server may do, and why. WP-19
installs this; until then the server kit only forwards logs.

The account has no shell and no password. Its SSH key is restricted to the
forced command `bastion-action`, which accepts only the action ids below with
validated arguments (the same rules as `app/respond/actions.py`, checked again
on the server). `sudo` allows exactly these commands and nothing else.

| Action | Command run as root | Why |
|--------|---------------------|-----|
| block_ip / unblock_ip | `/usr/sbin/nft add\|delete element inet bastion blocked_v4\|blocked_v6 { <ip> }` | Drop traffic from one address. Bastion uses its own `inet bastion` table, so the customer's ufw/iptables/nftables rules are never touched. |
| lock_user | `/usr/sbin/usermod --lock --expiredate 1 <user>` | Lock the password and expire the account so new logins (including by key) fail. |
| unlock_user | `/usr/sbin/usermod --unlock --expiredate '' <user>` | Undo of lock_user. |
| kill_sessions | `/usr/bin/loginctl terminate-user <user>` | End the account's login sessions. Cannot be undone, so it needs confirmation. |
| remove_ssh_key / restore_ssh_key | `/usr/local/lib/bastion/bastion-keys remove\|restore <user> <fingerprint>` | Move one key line out of `~user/.ssh/authorized_keys` into a backup (restore puts it back). A small root-owned helper, because sudo can't safely limit file edits. |
| disable_cron / restore_cron | `/usr/local/lib/bastion/bastion-quarantine cron\|restore-cron <file>` | Move a cron file (`/etc/cron.d/<name>` or `/var/spool/cron/crontabs/<user>`) into `/var/lib/bastion/quarantine` and back. |
| disable_unit | `/usr/bin/systemctl disable --now <unit>`, `/usr/bin/systemctl mask <unit>` | Stop a new service and keep it from starting again. |
| restore_unit | `/usr/bin/systemctl unmask <unit>`, `/usr/bin/systemctl enable --now <unit>` (only if it was enabled before) | Undo of disable_unit. |
| isolate_server / release_server | `/usr/local/lib/bastion/bastion-isolate on\|off` | Load or remove an nftables ruleset in the `inet bastion` table that drops all traffic except to and from the SOC and admin networks, so Bastion and the admins can still reach the server. |

Helpers in `/usr/local/lib/bastion/` are root-owned, mode 0755, not writable
by `bastion`, and validate their arguments themselves.
