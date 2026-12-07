# R10 Logging stopped, logs tampered with, or server silent

- **Code:** `backend/app/detect/rules/r10_defense_evasion.py`
- **MITRE ATT&CK:** T1562.001 Impair Defenses: Disable or Modify Tools, T1562.006 Indicator Blocking, T1070.002 Clear Linux or Mac System Logs, T1070.003 Clear Command History, T1565.001 Stored Data Manipulation
- **Severity:** medium; high for log tampering, wipe commands, forged lines, filtered facilities and a missing heartbeat
- **Events:** `logging_stopped`, `unit_stopped`, `unit_failed`, `file_access` (auditd key `bastion_log_tamper`), `process_exec`, `sudo_command`, `server_silent`, `log_lines_lost`, `log_forged`; from Bastion only: `log_stream_blocked`, `heartbeat_missing`, `logging_config_changed`, `server_enrolled`

Replaces the R00 demo rule from WP-09. Signals:

| Signal | Source | Without auditd |
|---|---|---|
| rsyslog reports "exiting" | rsyslog | yes |
| `rsyslog`, `auditd`, `systemd-journald` unit stopped or failed | systemd | yes |
| a logged-in user truncates, deletes or renames a file under `/var/log` | auditd syscall rule | no |
| commands that wipe logs or history: `auditctl -D` / `-e 0`, `shred`/`truncate`/`rm` on system logs, `journalctl --vacuum-*`, deleting `.bash_history`, `systemctl stop rsyslog` | auditd exec, sudo | sudo only |
| **server silent** past its threshold | Bastion's own clock | yes |
| **log lines lost** on the server: journald dropped lines before rsyslog forwarded them (`syslog_missed=N` in the heartbeat) | heartbeat | yes |
| **forged line**: a process other than root wrote a line as a program that only runs as root (`sshd`, `login`, `useradd`, `usermod`, `CRON`, `auditd`, …). Stored as `log_forged`; the line itself raises nothing | rsyslog sender uid | yes |
| **facility filtered**: the heartbeat's canaries on `auth`, `authpriv` or `cron` missing for the last two heartbeats | heartbeat | yes |
| **heartbeat missing** for 20 minutes while other lines still arrive | heartbeat | yes |
| **logging configuration changed**: the config hash in the heartbeat changed, or a sudo command wrote `/etc/rsyslog*`, journald's config, `/etc/audit`, `/etc/bastion` or the heartbeat units | heartbeat, sudo | yes |

The silence signal comes from Bastion itself: the worker's silence check writes
a `server_silent` event (source `bastion`, never from log content) when a server
sends nothing for longer than its threshold (default 15 min), and
`server_resumed` when it sends again. It still fires when an attacker stops
rsyslog so quickly that the "exiting" line is never forwarded.

`enroll.sh --with-auditd` adds:

```
-a always,exit -F arch=b64 -S truncate,ftruncate,unlink,unlinkat,rename,renameat \
   -F dir=/var/log -F auid>=1000 -F auid!=unset -k bastion_log_tamper
```

`logrotate` runs from cron/systemd timers without a login uid (`auid` unset),
so its rotations are not recorded.

## Log integrity (since 2026-12-07)

Closes F1-F3 of the 2026-12-06 attack simulation (docs/attack-scenarios.md).

**Forged lines.** `enroll.sh` turns on rsyslog's sender annotation
(`SysSock.Annotate`/`ParseTrusted` on imuxsock), and its forwarding template
puts the sender's uid, as the kernel reported it, into one structured-data
element of its own: `[bastion@32473 uid="1001"]`. The sender's own structured
data is never forwarded, so a sender can't supply the element. The receiver
(`app/ingest/trust.py`) stores a line from a non-root sender that claims a
root-only program as `forgery`/`root_program_forged` instead of parsing it,
so `logger -t sshd "Failed password … from <ip>"` raises one R10 alert
("Process with uid N wrote K log line(s) as sshd", per uid and hour) and no
R01/R02 and no block proposal. Lines without the element (servers enrolled
before this, imfile, the kernel) are parsed as before.

**Filters and config changes.** Every 5 minutes the heartbeat sends a hash of
the logging configuration (`cfg=`) and a sequence number, then one canary each
on `auth`, `authpriv` and `cron`. The worker's stream check
(`app/ingest/streams.py`) matches each heartbeat with the canaries of its own
run and writes a `log_stream_blocked` event when a facility's canaries are
missing for the last two heartbeats, `logging_config_changed` when the hash
changes, and `heartbeat_missing` when heartbeats stop but other lines arrive.
These events have source `bastion`; the same types from log content are ignored.

**Enrollment.** `enroll.sh` restarts rsyslog, which logs "rsyslog stopped". R10
skips clean stop signals (not crashes or kills) that arrive within
`enroll_grace_minutes` (2) of the
server's enrollment, which Bastion records itself (`server_enrolled`). The
heartbeat ignores journald drops from the first minute after enrollment.

## Known limitations

- Shell redirection (`> /var/log/auth.log`) is not a command and is only seen
  through the auditd truncate rule. Unsetting `HISTFILE` is not seen at all.
- Benign: package upgrades and reboots stop rsyslog (expect one medium alert
  per reboot), network outages make servers silent, and admins clearing logs on
  purpose. Tune with `ignore_users`, `ignore_exes`, `logging_units`,
  `report_silence` and the per-server silence threshold.
- Lost lines (added after the 2026-12-06 stress test): a burst of a few
  thousand lines per second overflows journald's socket to rsyslog, and
  journald's own "missed N messages" notice is often lost with them. The
  heartbeat counts those notices over 15 minutes; R10 raises one alert per
  server and hour with the largest count. Anyone on the server can send a
  heartbeat line, so the count only raises alerts and never suppresses one.
  Tune with `report_lost_lines`.
- Lines between rsyslog and Bastion are no longer lost on servers
  enrolled with RELP (since 2026-12-06): each line is acknowledged only once
  stored and re-sent otherwise (docs/receiver.md). Servers still on plain TCP
  syslog can lose in-flight lines on a reconnect without any alert; re-run
  `enroll.sh` on them.
- Root is trusted by design: a root process can still write lines as `sshd`,
  and root can rewrite the heartbeat script to send a fixed hash and canaries
  while filtering everything else. Writes through sudo to `/etc/bastion` and
  the logging config are reported; edits from a root shell are seen only when
  they change the hash before the heartbeat script itself is changed.
- Sender annotation needs a plain `module(load="imuxsock")` line in
  `/etc/rsyslog.conf` (Debian 12 and Ubuntu 24.04 have one). `enroll.sh` warns
  when it can't find it; forged lines from such servers are not recognised.
- Servers enrolled before 2026-12-07 send neither the uid nor canaries. Re-run
  `enroll.sh` on them; the checks stay off until they do.
- setuid tools (`sudo`, `su`, `passwd`, `gpasswd`) log with the real uid of the
  user who ran them, so their lines can't be told from a user's
  `logger -t sudo …` by uid alone. A local user can still forge sudo lines;
  the sender uid is kept on the stored raw line (`sender_uid`) for the analyst. Found in
  the 2026-12-07 live run, where treating sudo as root-only hid every real
  sudo command.
