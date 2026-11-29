# Normalized events and retention

Detection rules (M2) read only `events`, never raw log lines. Code:
`backend/app/ingest/normalize.py` (mappers), `backend/app/ingest/retention.py`,
`backend/app/models/events.py`.

## Pipeline

```
receiver -> raw_events (parsed, redacted, normalized=false)
worker, every 5 s -> normalize_pending(): settled rows (received > 5 s ago),
                     mapped -> upsert into events, raw rows marked normalized
worker, daily     -> run_retention(): delete expired events and raw_events
```

The job selects pending rows with `FOR UPDATE SKIP LOCKED`, so a second worker
can't process the same rows. A mapper that fails on one row is logged (row id
and parser only, never content) and does not stop the batch.

## Schema (`events`, `schema_version = 1`)

| Column | Meaning |
|---|---|
| `tenant_id`, `server_id` | from the sending server's certificate, never from log content |
| `event_key` | stable SHA-256 key, unique per tenant (see Dedup) |
| `time` | time in the log line; `received_at` instead if it is more than 5 min in the future (the reported value is kept in `details.reported_time`) |
| `received_at` | when Bastion received the first raw line |
| `source` | `sshd`, `pam`, `sudo`, `su`, `accounts`, `cron`, `systemd`, `apt`, `dpkg`, `firewall`, `apparmor`, `auditd`, `rsyslogd`, `bastion` (Bastion's own `server_silent` / `server_resumed` events from the silence check; never from log content) |
| `category` | `authentication`, `session`, `privilege`, `account`, `persistence`, `process`, `service`, `package`, `network`, `file`, `logging` |
| `type` | e.g. `ssh_login`, `pam_auth_failure`, `sudo_command`, `sudo_not_in_sudoers`, `su`, `user_created`, `group_member_added`, `crontab_replace`, `unit_stopped`, `package_install`, `firewall_packet`, `process_exec`, `file_access`, `logging_stopped` |
| `outcome` | `success`, `failure`, `blocked`, `allowed`, `unknown` |
| `actor_user`, `actor_uid`, `actor_process` | who did it (for auditd: the login uid `auid`, so `sudo bash` still shows the person) |
| `src_ip`, `src_port` | remote side (INET; only valid IP addresses, anything else goes to `details.src_ip_raw`) |
| `target_user`, `target_uid`, `target_group`, `target_file`, `target_unit`, `target_package` | what it was done to |
| `dst_ip`, `dst_port` | firewall destination |
| `command` | sudo command, cron job, apt command line, or auditd EXECVE arguments (hex-decoded) |
| `src_country`, `src_asn` | placeholders, filled by offline enrichment in WP-15 |
| `details` | everything else rules may need (auth method, key fingerprint, audit key, tty, versions, ...) |
| `raw_refs` | ids of the raw events this event was built from |

All values except identity are untrusted. Typed columns are length-capped and
type-checked, and the CLI strips control characters before printing.

## Mapping rules

- Every parser action is either mapped or listed in `IGNORED_ACTIONS` with the
  reason. `tests/test_normalize.py` fails when a fixture line produces neither.
- auditd: records with the same `audit(time:serial)` (SYSCALL + EXECVE + PATH
  + CWD + PROCTITLE) become one event: `process_exec` if it is an execve,
  `file_access` for watched files (the rule key is in `details.audit_key`),
  otherwise `syscall`. A record that arrives later rebuilds and updates the
  same event. USER_*/CRED_* records are skipped because PAM logs the same facts.
- apt: one event per package. The transaction's `Requested-By` (actor) and
  `Commandline` are attached. dpkg logs `package_*` events too (source `dpkg`),
  which also covers `dpkg -i` of local packages. Rules should count one of the
  two sources, not both.
- sshd and PAM both log failed passwords (`ssh_login` failure and
  `pam_auth_failure`). Rules choose one type, so each attempt is counted once.

## Dedup and idempotency

`event_key` = SHA-256 of server id, source, and the raw event's dedup key
(plus the package name for apt). For auditd it is the server id and the
audit record id. Normalization upserts on `(tenant_id, event_key)`, so running
it again over the same raw rows updates the same events instead of adding new
ones (tested by resetting `normalized` and re-running).

## Retention

- Tenant setting `retention_days` (1-3650). Without one, `RETENTION_DAYS_DEFAULT`
  (90) applies. An invalid stored value falls back to the default and is logged.
- Show or set it: `python -m app.cli tenant retention --tenant <slug> [--days N]`
  (audited as `settings.changed`).
- The worker deletes events and raw events with `received_at` older than the
  cutoff, per tenant, in chunks. Age uses Bastion's own receive time, so a forged
  log timestamp can't extend or shorten retention.
- Each run writes `retention.run` per tenant: days, cutoff and deleted counts.
- Recent events: `python -m app.cli ingest events --tenant <slug> [--limit N]`.

## Settings

| Variable | Default | |
|---|---|---|
| `WORKER_NORMALIZE_INTERVAL_S` | 5 | how often pending raw events are normalized |
| `WORKER_NORMALIZE_BATCH` | 2000 | rows per batch (up to 20 batches per run) |
| `WORKER_RETENTION_INTERVAL_S` | 86400 | retention run interval (first run 5 min after start) |
| `RETENTION_DAYS_DEFAULT` | 90 | retention for tenants without their own setting |
