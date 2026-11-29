# R00 Logging stopped (demo)

- **Code:** `backend/app/detect/rules/r00_logging_stopped.py`
- **MITRE ATT&CK:** T1562.001 Impair Defenses: Disable or Modify Tools
- **Severity:** medium
- **Events:** `logging_stopped` (rsyslogd "exiting on signal")
- **Config:** only `enabled` and `severity`

One alert per stop message. It exists to prove the detection pipeline end to
end (WP-09) and is folded into rule 10 (defense evasion) in WP-12.

## Known limitations

- rsyslog logs its exit message while shutting down. Whether that line still
  reaches KMU-SOC depends on the shutdown order, so a missing alert does not
  mean logging kept running. Rule 10 adds silence detection and systemd
  `rsyslog.service` stops.
- Package upgrades and reboots stop rsyslog too (benign).
