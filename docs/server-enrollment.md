# Server enrollment

How a Debian or Ubuntu server is connected to Bastion, and exactly what that
changes on the server.

## Steps for an admin

Until the web UI and admin login exist (WP-21/23), enrollment runs from the CLI
inside the api container:

```bash
C="docker compose -f deploy/docker-compose.yml exec api python -m app.cli"
$C tenant create --name "Alpha AG" --slug alpha      # once per customer
$C server add    --tenant alpha --name web1
$C server enroll --tenant alpha --name web1          # prints a one-time install command
```

Copy the printed command and run it once on the server as a user who can `sudo`.
Append `--with-auditd` for exec and file-change visibility (needed for full
coverage of rules 7 and 12). The command:

1. downloads `enroll.sh` to a `mktemp` file and checks its SHA-256 (pinned in the command),
2. runs it with the single-use token and the expected CA fingerprint.

`server list` shows each server's status. `server revoke --reason ...` stops
Bastion from accepting the server's certificate. `server enroll` again on an
active server re-enrolls it: a new certificate replaces the old one, which then
stops working. That is also how certificates are renewed (validity: 1 year by
default, `SERVER_CERT_VALIDITY_DAYS`).

## Security model

| Property | How |
|---|---|
| Server private key never leaves the server | The script generates it locally and sends only a CSR |
| Token can't be reused or replayed later | Single use, expires after 1 h (`ENROLLMENT_TOKEN_TTL_S`), only its SHA-256 is stored, a new token replaces an unused one |
| Script can't be swapped in transit | Its SHA-256 is part of the command shown to the admin |
| CA can't be swapped in transit | The script compares the returned CA with the fingerprint in the command |
| A cert can't speak for another tenant | The receiver maps the cert serial to a server row; the tenant comes from that row, never from the cert subject or log content |
| Old or revoked certs stop working | Only the current serial of an active server is accepted (`find_active_server_by_serial`) |
| CSR can't choose its identity | Subject and extensions from the CSR are ignored; CN is the server id. Keys: EC P-256/P-384 or RSA >= 2048 |
| CA key protected at rest | AES-256-GCM with the master key (Docker secret), bound to its purpose |
| Bad requests don't burn the token | The CSR is validated before the token is consumed |
| Every step audited | `server.created`, `server.enrollment_issued`, `server.enrolled`, `server.revoked` |

Use HTTPS for `PUBLIC_URL` outside test setups (reverse proxy, WP-26): over
plain HTTP the token could be sniffed before it is used. The token is briefly
visible in the server's process list while the script runs.

## What changes on the server

| Path / item | Purpose | Removed by `--uninstall` |
|---|---|---|
| packages `rsyslog`, `rsyslog-relp`, `curl`, `openssl`, `ca-certificates` (only if missing) | Acknowledged (RELP) log forwarding over TLS | no (shared system packages) |
| `/etc/bastion/client.key` (0600, or 0640 group `syslog` on Ubuntu) | This server's private key | yes |
| `/etc/bastion/client.pem`, `/etc/bastion/ca.pem` | Its certificate and the Bastion CA | yes |
| `/etc/bastion/enrollment.conf` | Server id and receiver address (for support) | yes |
| `/etc/rsyslog.d/60-bastion.conf` | Forward `auth`, `authpriv`, `cron`, `daemon`, `kern`, `syslog` (rsyslog start/stop, for detecting stopped logging), `local6` (apt/dpkg history via imfile) and `user.notice` over RELP on TLS 1.2+ with mutual auth and a 1 GB disk queue; Bastion acknowledges each line once stored and rsyslog re-sends anything unacknowledged | yes |
| one line in `/etc/rsyslog.conf`: `module(load="imuxsock")` gets `SysSock.Annotate="on" SysSock.ParseTrusted="on"` and the comment `# bastion: sender annotation` (original copied to `/etc/bastion/rsyslog.conf.orig`) | rsyslog records the kernel-verified uid of each local sender, and the forwarding template sends it as `[bastion@32473 uid="N"]`, so Bastion can tell sshd's own lines from a user's `logger -t sshd` (R10 forged lines). Changes no filtering and no local log file | yes (the line is restored) |
| `bastion-heartbeat.service` + `.timer`, `/etc/bastion/heartbeat.sh`, `/etc/bastion/enrolled_at` | `logger` line every 5 minutes, so Bastion can tell a quiet server from a silenced one. It also reports how many lines journald dropped before rsyslog could forward them in the last 15 minutes (`syslog_missed=N`, not counting the first minute after enrollment), a hash of the logging configuration (`cfg=`), and sends one canary line each on `auth`, `authpriv` and `cron` so a filter that drops one facility shows (R10). Runs as root only to read journald's own messages (`journalctl -u systemd-journald`) and the logging config files; it changes nothing | yes |
| with `--with-auditd`: packages `auditd`, `audispd-plugins`; `/etc/audit/rules.d/60-bastion.rules`; audisp syslog plugin set active | Watches on `/etc/passwd`, `/etc/shadow`, `/etc/group`, sudoers, `/root/.ssh`, `sshd_config`, systemd units, cron; `execve` by logged-in users; truncate/unlink/rename under `/var/log` by logged-in users (R10) | rules yes, packages no |

The script also sends the server's SSH host public key (`/etc/ssh/ssh_host_ed25519_key.pub`)
with the single-use token, so Bastion can pin it for response actions. It is only
used by the executor, never for log identity; a malformed key is ignored.

Nothing listens on the server, no inbound access is needed, and no Bastion code
runs there. Response actions are separate, off by default, and installed only
with `install-response.sh` (see [permissions.md](permissions.md)).

## Operator setup

- `scripts/gen-master-key.sh` creates `deploy/secrets/master.key`, then
  `sudo chown 10001:10001 deploy/secrets/master.key`. Back it up **separately**
  from database backups.
- Set `PUBLIC_URL` and `RECEIVER_HOST` (and `RECEIVER_PORT`, default 6514) in `deploy/.env`.

## Testing

- Unit and API tests: `backend/tests/test_ca.py`, `test_enrollment.py`, `test_enroll_api.py`, `test_secretbox.py`.
- End to end: `scripts/test-enrollment-e2e.sh` enrolls fresh `debian:12` and
  `ubuntu:24.04` containers against the running stack with the real install command.
- Accepting and rejecting logs over TLS with these certificates is tested with the receiver in WP-06.
