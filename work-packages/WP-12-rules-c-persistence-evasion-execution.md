# WP-12 Rules C: persistence, defense evasion and execution
Milestone: M2 · Depends on: WP-09 · Size: M

## Goal
Detect attackers staying in, hiding their tracks and running malicious code.

## Rules
9. Persistence: new or changed systemd unit or cron job
10. Defense evasion: logs cleared or truncated, rsyslog/auditd stopped, or a server silent beyond its threshold
11. Package installed or removed outside the usual pattern, or known offensive tooling installed
12. Suspicious command execution (auditd): download-and-execute (`curl | sh`), reverse-shell patterns, binaries run from `/tmp` or `/dev/shm`

## Deliverables
Per rule: implementation, MITRE mapping, config, unit tests (positive + benign), doc in `/docs/rules/`. Baseline logic for "usual pattern" documented (e.g. rolling per-server baseline of maintenance hours and package activity). Evidence stores the unit file or cron line for undo in WP-19.

## Acceptance criteria
- At least 3 positive and 3 benign cases per rule
- Baselines handle new servers with little history without flooding alerts
- Rule 12 matching is done on parsed fields, never by executing or evaluating log content
- No engine changes required

## Out of scope
Response actions, UI.
