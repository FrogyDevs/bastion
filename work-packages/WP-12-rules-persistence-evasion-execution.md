
## Decisions (2026-11-29)
- No engine changes. The silence check (WP-07) now also writes `server_silent` / `server_resumed` events with source `bastion`, so R10 reads silence like any other event. These come from Bastion's clock and state, never from log content.
- R00 is retired: R10 covers rsyslog stops and more. The R00 class stays as an engine-test fixture, outside `ALL_RULES`.
- New auditd rule `bastion_log_tamper` (truncate/unlink/rename under /var/log by logged-in users) in `enroll.sh --with-auditd`. logrotate has no login uid, so it is not recorded.
- Baselines (per server, 30-day lookback): R09 known started units, judged after 7 days of history; R11 UTC hours of package changes, judged after changes on 3 distinct days over 7 days. Upgrades are never judged. New servers don't flood.
- R12 matches parsed command lines with bounded regexes over text capped at 4 KiB, and never executes or evaluates content. It also checks sudo and cron commands, so it partly works without auditd. Temp-dir binaries alert once per program, server and day.
- Undo data in entities: unit, file, crontab owner (R09); package, version, operation (R11). Unit/crontab contents are not logged, so WP-19 reads them on the server.
