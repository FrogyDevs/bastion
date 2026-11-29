# Fixtures

Syslog test data, so every test and demo runs without real servers.

`linux/<set>/<source>.log` holds one RFC 5424 message per line, exactly as the
enrollment config forwards it (`RSYSLOG_SyslogProtocol23Format`). Lines starting
with `#` are comments. Each set has a `manifest.json` with its provenance and
line counts.

| Set | Provenance | Sources |
|---|---|---|
| `debian-12`, `debian-13`, `ubuntu-22.04`, `ubuntu-24.04` | **recorded** in throwaway containers by `scripts/record-fixtures.sh` | sshd (spray, invalid users, password and key logins), sudo (ok, wrong password, not in sudoers), su, account/group changes, cron, apt/dpkg history, other |
| `synthetic` | **hand-written** from documented formats | systemd units, ufw/nftables kernel logs, auditd (audisp syslog plugin) |

systemd, the kernel log and auditd can't run in an unprivileged container, so
those sets are written by hand. Treat them as a format reference and
re-check them against a real VM when one is available.

No real customer or personal data: users (`alice`, `bob`, `mallory`) and
passwords are made up, container addresses are rewritten to documentation
ranges (target `192.0.2.10`, others `203.0.113.x`). `backend/tests/test_fixtures.py`
checks that no other addresses or the test passwords appear.

Re-record: `DOCKER="sudo docker" scripts/record-fixtures.sh` (about 2 minutes per distro).
Replay to a receiver: `python -m app.ingest.replay --help`.

Note: Debian 13 (OpenSSH 10) logs authentication as `sshd-session`, not `sshd`.
