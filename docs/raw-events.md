# Raw events, parsers and server health

## raw_events

One row per accepted syslog message (`backend/app/models/events.py`).
`tenant_id` and `server_id` come from the sender's certificate; every other
column is untrusted content from the server.

| Column | Notes |
|---|---|
| `received_at` / `event_time` | when Bastion got it / the timestamp in the message (UTC; RFC 3164 has no zone, flagged by the parser) |
| `facility`, `severity`, `syslog_format`, `reported_hostname`, `program`, `procid` | from the syslog header |
| `message` | message text, size-capped by the receiver, **redacted** (`app/core/redaction.py`) |
| `parse_status` | `parsed`, `unknown` (no parser, or a line the parser doesn't know) or `error` (parser failed) |
| `parser`, `action`, `fields` | parser output, e.g. `sshd` / `login_failed` / `{"user": "root", "src_ip": ...}`; string values redacted |
| `dedup_key` | SHA-256 of server id, event timestamp and redacted message. Unique per server, so re-ingesting the same lines adds nothing |

Known trade-off: two identical lines from the same server with the same
timestamp are stored once. RFC 5424 timestamps carry microseconds, so this only
bites low-resolution sources.

## Parsers

`backend/app/ingest/parsers/`, chosen by program name (`PARSERS` in `__init__.py`):

| Program(s) | Parser | Actions (examples) |
|---|---|---|
| `sshd`, `sshd-session` | sshd | login_success (method, key fingerprint), login_failed, invalid_user, max_auth_exceeded, connection_closed, disconnected |
| any program's `pam_*(...)` lines, `unix_chkpwd` | pam | auth_failure (rhost, user), session_opened/closed, password_changed, user_unknown |
| `sudo` | sudo | command, auth_failed (attempts), not_in_sudoers, command_not_allowed |
| `su` | su | su_success, su_failed |
| `useradd`, `usermod`, `userdel`, `groupadd`, `groupdel`, `gpasswd`, `chpasswd`, `passwd`, `chage` | accounts | user_created (uid), user_deleted, group_member_added, user_changed, user_locked |
| `CRON`, `cron`, `crontab` | cron | job_run (command), crontab_replace, crontab_delete |
| `systemd` | systemd | unit_started/stopped/failed, unit_file_warning, daemon_reload_requested |
| `apt-history`, `dpkg` | apt / dpkg | package_install/remove/upgrade (packages), command_line, dpkg_status |
| `kernel` | firewall / kernel | packet_logged (ufw/nftables: verdict, src/dst, ports), apparmor_denied |
| `audisp-syslog`, `auditd` | auditd | audit_syscall (key, exe, auid), audit_execve (decoded args), audit_path, audit_user_auth |
| `bastion-heartbeat`, `rsyslogd` | heartbeat / rsyslogd | heartbeat, daemon_start |

Rules: parsers never raise. A failure on one line is stored as `error` and the
next line is parsed as usual. Only anchored, bounded patterns are used, and
there are timing tests on hostile input. Every fixture line must parse, or be
listed in `fixtures/linux/expected-unknown.txt` with a reason
(`tests/test_parsers.py`).

Records that span several lines (apt history transactions, auditd SYSCALL +
EXECVE + PATH with the same `audit_serial`) are stored line by line. They are
correlated in WP-08 normalization (see docs/events.md).

## Server health

- `servers.last_seen_at` is updated with every stored batch.
- The worker checks every 60 s and marks `active` servers that have been quiet
  for longer than `silence_threshold_s` (default 900 s, three missed
  heartbeats) as **silent**. This is audited as `server.silent`. The next
  message flips the server back to active (`server.resumed`).
- `python -m app.cli server health --tenant <slug>` shows last seen,
  messages per minute and the unparsed share per server.
- `python -m app.cli ingest unknown --tenant <slug>` lists programs whose lines
  weren't parsed.
- Metrics: the receiver's `receiver stats` log line includes storage totals
  (inserted, duplicates, parsed/unknown/error), maximum lag between the event
  time and the receive time, and queued messages.
