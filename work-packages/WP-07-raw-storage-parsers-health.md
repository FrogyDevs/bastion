# WP-07 Raw storage, log source parsers and server health
Milestone: M1 · Depends on: WP-06 · Size: M

## Goal
Every accepted log line is stored, parsed by the right log-source parser, and each server's health is visible.

## Deliverables
- `raw_events` table: tenant_id, server_id, received_at, syslog timestamp, facility/severity, program, message (size-capped), parse status
- Parsers per log source (Debian/Ubuntu formats): sshd (accepted/failed password and publickey with key fingerprint, invalid user, disconnects), PAM, sudo (command, target user, failures, "NOT in sudoers"), su, useradd/usermod/userdel/groupadd/gpasswd, cron, systemd unit start/stop/enable, apt history and dpkg, ufw/nftables kernel logs, auditd (EXECVE, SYSCALL, PATH, file watch keys)
- Unparsed lines kept with `parse_status=unknown` and counted per program
- Server health: last_seen per server, message rate, parse error rate; worker job marks servers `silent` after their threshold
- Metrics/logging: lag, drops, parse errors per server

## Acceptance criteria
- Every fixture line from WP-06 parses into the expected fields, or is explicitly marked unknown
- Re-ingesting the same fixture yields no duplicate raw events (stable key from server, timestamp and content hash)
- A stopped server is marked silent after its threshold (tested with a fake clock)
- Parser failure on one line never stops ingestion of the next

## Out of scope
Normalization into the shared event schema (WP-08), detection.

## Decisions (2026-11-29)
- Parsing happens at ingest, in the receiver's database sink; message text and string fields are redacted before storage (`PWD`/`OLDPWD` are exempt, they are working directories).
- Dedup key = SHA-256 of server id, event timestamp and redacted message; unique per server.
- Multi-line records (apt history, auditd SYSCALL/EXECVE/PATH) are stored per line and correlated in WP-08.
- Health is shown by the CLI (`server health`, `ingest unknown`) until the UI exists (WP-23).
