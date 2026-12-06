# R10 Logging stopped, logs tampered with, or server silent

- **Code:** `backend/app/detect/rules/r10_defense_evasion.py`
- **MITRE ATT&CK:** T1562.001 Impair Defenses: Disable or Modify Tools, T1070.002 Clear Linux or Mac System Logs, T1070.003 Clear Command History
- **Severity:** medium; high for log tampering and wipe commands
- **Events:** `logging_stopped`, `unit_stopped`, `unit_failed`, `file_access` (auditd key `bastion_log_tamper`), `process_exec`, `sudo_command`, `server_silent`, `log_lines_lost`

Replaces the R00 demo rule from WP-09. Signals:

| Signal | Source | Without auditd |
|---|---|---|
| rsyslog reports "exiting" | rsyslog | yes |
| `rsyslog`, `auditd`, `systemd-journald` unit stopped or failed | systemd | yes |
| a logged-in user truncates, deletes or renames a file under `/var/log` | auditd syscall rule | no |
| commands that wipe logs or history: `auditctl -D` / `-e 0`, `shred`/`truncate`/`rm` on system logs, `journalctl --vacuum-*`, deleting `.bash_history`, `systemctl stop rsyslog` | auditd exec, sudo | sudo only |
| **server silent** past its threshold | Bastion's own clock | yes |
| **log lines lost** on the server: journald dropped lines before rsyslog forwarded them (`syslog_missed=N` in the heartbeat) | heartbeat | yes |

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
