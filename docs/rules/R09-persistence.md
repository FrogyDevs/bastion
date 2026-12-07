# R09 New or changed systemd unit or cron job

- **Code:** `backend/app/detect/rules/r09_persistence.py`
- **MITRE ATT&CK:** T1543.002 Create or Modify System Process: Systemd Service, T1053.003 Scheduled Task/Job: Cron
- **Severity:** medium; high for a write to a unit or cron file seen by auditd or in a sudo command line
- **Events:** `file_access` (auditd key `bastion_persistence`), `sudo_command`, `crontab_replace`, `crontab_delete`, `unit_started` (30-day lookback)

Signals:

1. **auditd** (`enroll.sh --with-auditd`): a write to `/etc/systemd/system/`,
   `/etc/cron.d/` or `/var/spool/cron/`, with file path, writing user and
   program. Package installs (`dpkg`, `apt`) are ignored by default.
2. **cron's log:** a user's crontab replaced or deleted (`crontab -e`,
   `crontab file`, `crontab -r`). Works without auditd.
3. **sudo command lines** (no auditd needed): a sudo command that writes a cron
   file (`/etc/cron.d`, `/etc/crontab`, `/etc/cron.*`, `/var/spool/cron`), a
   systemd unit (`/etc/systemd/system`, `/lib/systemd/system`,
   `/usr/lib/systemd/system`), `/etc/init.d`, `/etc/rc.local`, `/etc/profile.d`
   or `/etc/update-motd.d`. High, no baseline needed: the write itself is logged.
4. **Baseline of started services, per server:** a systemd service that has not
   started on this server in the last 30 days. Reported once per server and
   unit.

## Baseline

The unit baseline is the set of units started on the server within the 30-day
lookback. A server is judged only once its history spans `baseline_days` (7).
Until then, new servers and the first week after enrollment produce no
"new service" alerts, so setup work doesn't flood. Transient units (scopes,
slices, timers, sessions, apt/dpkg/man-db/logrotate jobs, getty, systemd's own
units, Bastion's heartbeat) are ignored by default (`ignore_units`). Tenants add
their own with `extra_ignore_units`.

## Undo data (WP-19)

Entities keep the unit name, file path or crontab owner. The crontab content
and the unit file content are not in the logs. WP-19 reads them on the server
before disabling or restoring.

## Known limitations

- Without auditd, a unit file or cron.d file written from a root shell (not
  through sudo) and never started is not seen. `/etc/systemd/user/` and
  `~/.config/systemd/` are not watched.
- A malicious unit named like a known one (e.g. `nginx.service` replaced in
  place) is only seen through auditd.
- Benign: new software deployments and configuration management. Tune with
  `extra_ignore_units`, `ignore_exes` and `ignore_users`.
- The baseline and the report window use the time Bastion received each event,
  not the server's clock, so a line backdated by root (clock set back) still
  counts as new (F6 of the 2026-12-06 attack simulation).
