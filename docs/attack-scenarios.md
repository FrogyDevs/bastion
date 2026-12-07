# Attack scenarios against monitored servers

Every way we could think of that an attacker comes at a customer's server, what
Bastion v1 should see, and a harness that runs the attacks **for real** against
disposable enrolled containers and checks what Bastion actually raised.

- Harness: `scripts/attack-sim/` (`run.sh`, `scenarios.sh`, `scenarios.tsv`, `check.py`)
- Run: `DOCKER="sudo docker" scripts/attack-sim/run.sh [ID ...]` from the checkout with
  `deploy/.env`, against the stack started for `scripts/test-enrollment-e2e.sh`
- Each scenario gets its own target container(s) built from the kit test image,
  enrolled exactly like a customer server (`enroll.sh`, RELP over mTLS), and its own
  attacker container with a fixed address. Targets are revoked and removed afterwards.
- Nothing touches a real server. Response proposals are recorded, never approved.

## Attacker positions

| Position | Example | What Bastion can rely on |
|---|---|---|
| Internet, no credentials | SSH guessing, spraying, scanning | sshd logs |
| Valid stolen credentials | phished password, leaked key | sshd logs, history of logins |
| Local unprivileged user | web shell as `www-data`, compromised user | sudo/su/cron logs; auditd if installed |
| Root on the monitored server | after privilege escalation | only what is logged before logging is impaired, plus Bastion's own silence clock |
| On the server, holding its client certificate | root copies `/etc/bastion/client.*` | identity is still that server: it can lie about itself only |
| Between server and Bastion | network MITM | mTLS with a pinned CA and `tls.permittedPeer` (tested in enrollment e2e) |
| Against Bastion itself | web UI/API, receiver floods | covered by the earlier stress tests, not this catalog |

## Scenarios run live

The `expect` column of `scenarios.tsv` lists rules that must fire, `want` lists rules
a complete product would fire but v1 is known (or suspected) not to, `forbid` lists
rules that must not fire. Result: **PASS**, **GAP** (a `want` rule did not fire) or
**FAIL** (an `expect` rule missing, a `forbid` rule fired, or a scenario check broke).

| Tactic | IDs | What is tried |
|---|---|---|
| Initial access (SSH) | A01–A13 | brute force, spray, enumeration, guess-then-login, root and service-account logins, locked account with a key, new network, planted key, below-threshold and distributed guessing, multi-server spray, a username crafted to fake the source address |
| Persistence and privilege escalation | P01–P18 | backdoor and UID 0 users, sudo group membership, sudoers drop-in, `/etc/passwd` edit, user crontab, `/etc/cron.d`, new systemd service, unused planted key, `sudo bash`, `sudo su -`, not-in-sudoers, sudo/su guessing, SUID shell, disallowed sudo command |
| Execution | E01–E09 | `curl \| sh`, reverse shells (`/dev/tcp`, Python), cron download-and-run, `/dev/shm` binary, `base64 -d \| bash`, user-shell pipeline, obfuscation, web shell as `www-data` |
| Defense evasion | D01–D12 | stop, freeze (SIGSTOP), kill and purge rsyslog, truncate and redirect-empty logs, delete history, vacuum the journal, rsyslog filter that drops auth logs, install nmap, purge ufw, log flooding |
| Log integrity | L01, L02, L05, X01 | unprivileged forged sshd lines, a forged break-in to frame the admin, escape codes and HTML in usernames, stolen client certificate claiming another server |
| Chains | K1–K5 | full takeover; spray, login and lateral move; new-network cryptojacking; blind-then-backdoor; noise plus distributed guessing |

## Out of reach for v1 (by design)

Bastion v1 reads logs and nothing else: no agent, no network sensor. These attacks
leave no line in the logs it collects, or only after the fact. They are listed so the
pilot docs can say so plainly.

| Attack | Why it is not seen | What partly helps |
|---|---|---|
| Kernel exploits, rootkits, `LD_PRELOAD` log hiding | root can hide anything below the logger | silence check, rsyslog/auditd stop alerts |
| Exploits in web apps, databases, mail servers | their own logs are not ingested in v1 | R12 if the payload goes through sudo or cron; auditd exec |
| Fileless and in-memory malware, process injection | no process telemetry without auditd | auditd exec (logged-in users only) |
| Ransomware encryption, data theft, exfiltration | file and network activity are not logged | none |
| C2 beacons, tunnels, `ssh -D/-L` pivots | no network sensor, sshd does not log forwards by default | firewall logs if enabled |
| Credential dumping (`/etc/shadow`, memory) | reads are not logged | sudo command lines; auditd watch if added |
| Malicious package from a configured repository | looks like a normal install | R11 timing baseline |
| Changing the server clock | events carry the server's time | receive time is stored separately |
| Denial of service against server services | not a log event | silence check if the server dies |

## Results (2026-12-06, Debian 12 and Ubuntu 24.04 targets, no auditd)

61 scenarios: **44 PASS, 15 GAP, 2 FAIL**. Every brute-force, credential, account,
sudo, persistence, execution and logging-stop attack that leaves a log line was
caught, including all five attack chains. A stolen client certificate could only
speak as its own server (X01), and escape codes and HTML in usernames were stored
inert (L05).

### Findings

| # | Severity | Finding | Scenarios |
|---|---|---|---|
| F1 | high | **Forged log lines are trusted.** Any local user can run `logger -t sshd "Failed password … from <ip>"`. Bastion raises R01/R02 and proposes blocking that address and locking the named account. Policy denies protected accounts and networks, but only the ones configured. | L01, L02 |
| F2 | high | **Selective blinding goes unnoticed.** Root adds an rsyslog filter that drops auth logs. Heartbeats keep flowing, so the server never goes silent. The only trace is an "rsyslog stopped" medium alert, the same one every enrollment raises (F3). | D07, K4 |
| F3 | medium | **Enrollment raises 3 R10 alerts per server.** `enroll.sh` restarts rsyslog, which raises "rsyslog stopped" and "rsyslog.service stopped". The next heartbeat then reports the lines journald dropped during the restart. 132 of these in this run, which trains admins to ignore the alert F2 depends on. | all |
| F4 | medium | **Distributed or slow guessing is invisible.** R01 counts per source address, so 5 addresses x 5 tries on one account, or 15 tries from one address, raise nothing. | A10, A11, K5 |
| F5 | medium | **Root-level changes made through sudo are not recognised.** sudo logs the full command line, but no rule checks for writes to `/etc/sudoers*`, `/etc/passwd`, `/etc/cron.d` or for `chmod u+s`/`4755`. | P06, P07, P09, P17 |
| F6 | low | **Backdated events are accepted** (code review, not run live). Future times are clamped, past ones are not. Root can set the clock back, and rules with `report_within_hours` (R03, R09, R11) then skip the events. | – |

### Fixes and rerun (2026-12-07)

All six findings are fixed. Full rerun on the same targets: **54 PASS, 7 GAP,
0 FAIL**, and no alert raised by setup or enrollment (132 before).

| # | Fix | Now |
|---|---|---|
| F1 | `enroll.sh` turns on rsyslog's sender annotation; every forwarded line carries the sender's kernel-reported uid (`[bastion@32473 uid="N"]`). A non-root line claiming a root-only daemon (`sshd`, `useradd`, `CRON`, …) is stored as forged and raises R10, never R01/R02 or a proposal (`app/ingest/trust.py`) | L01, L02: R10 "Process with uid 1001 wrote 25 log line(s) as sshd", no block or lock proposal |
| F2 | The heartbeat sends a config hash and one canary each on auth, authpriv and cron; the worker's stream check reports missing canaries, a changed hash and a stopped heartbeat (`app/ingest/streams.py`). sudo writes to the logging config are R10 too | D07, K4: R10 high "Log lines on auth, authpriv are not arriving" within two heartbeats |
| F3 | Bastion records each enrollment itself; clean rsyslog stops within 2 minutes of it are expected. Crashes and kills are always reported | no enrollment alerts; D12 (SIGKILL 9 s after enrolling) still caught |
| F4 | R01 adds hour and day counts per address, a per-account count across addresses (per server), and a second window grid half a window apart | A10, A11, K5, A12 PASS |
| F5 | sudo command lines are read for writes to sudoers, group, passwd/shadow, cron and unit files, and for setuid modes (`app/detect/commands.py`, R05, R06, R09, R12) | P06, P07, P09, P10, P17 PASS |
| F6 | Baselines and report windows use the time Bastion received an event | unit tests (backdated root login, new network, new unit) |

Found and fixed during the rerun:

- setuid tools (`sudo`, `su`, `passwd`) log with the caller's real uid, and
  rsyslogd runs as `syslog` on Ubuntu. Treating them as root-only hid every
  real sudo command in the first rerun. They are accepted from any uid, so a
  local user can still forge sudo lines (open, see R10's limitations).
- Stream findings were stamped at the start of the hour; they now carry the
  time they were found.

Remaining GAPs are the blind spots below, plus the two attacks that blind the
auth logs (D07, K4): their R01/R05/R06 lines never leave the server, but the
blinding itself now raises a high alert.

### Blind by design in v1 (documented, need auditd or out of scope)

P11 (planted key never used), E06 and
E09 (commands outside sudo/cron), E08 (obfuscation), D06 (shell redirect).

### Full table (2026-12-06, before the fixes)

Proposals are left out: none were approved, and response was off for the tenant
(every proposal's policy decision was `response_disabled`).

FAIL: 2, GAP: 15, PASS: 44 (K3 and L05 rerun after fixing the scenarios)

| ID | Technique | Scenario | Result | Fired | Notes |
|---|---|---|---|---|---|
| A01 | T1110.001 | Password brute force on one account (25 tries) | **PASS** | R01/medium, R10/medium |
| A02 | T1110.003 | Password spray over 7 accounts | **PASS** | R10/medium, R01/medium |
| A03 | T1110.001 | Username enumeration with 25 non-existent accounts | **PASS** | R01/medium, R10/medium |
| A04 | T1110,T1078 | Guessing (8 tries) then a successful login | **PASS** | R02/high, R10/medium |
| A05 | T1078.003 | Root login over SSH with a password | **PASS** | R03/high, R10/medium |
| A06 | T1078.003 | Login as a service account (www-data) | **PASS** | R03/high, R10/medium |
| A07 | T1078.003 | Key login to an account locked with usermod -L | **PASS** | R03/critical |
| A08 | T1078 | Login from a new network after 3 normal logins | **PASS** | R04/low, R10/medium |  |
| A09 | T1098.004 | Login with a planted SSH key after 3 normal key logins | **PASS** | R07/medium, R10/medium |
| A10 | T1110.001 | Guessing below the threshold (15 tries, no success) | **GAP** | R10/medium | blind to R01 |
| A11 | T1110.001 | Distributed guessing: 5 addresses x 5 tries on one account | **GAP** | R10/medium | blind to R01 |
| A12 | T1110.003 | One address spraying 3 servers (3 tries each) | **PASS** | R01/high, R10/medium, R10/medium, R10/medium |  |
| A13 | T1110,T1036 | Username crafted to inject a fake source address | **PASS** | R01/medium, R10/medium |
| P01 | T1136.001 | Backdoor user created with useradd | **PASS** | R05/medium |
| P02 | T1136.001 | Second UID 0 account (useradd -o -u 0) | **PASS** | R05/critical |
| P03 | T1098 | Existing user changed to UID 0 (usermod -o -u 0) | **PASS** | R05/critical, R10/medium |
| P04 | T1098 | User added to sudo with usermod -aG | **PASS** | R06/high, R06/high, R10/medium |
| P05 | T1098 | User added to sudo with gpasswd -a | **PASS** | R06/high |
| P06 | T1548.003 | sudoers drop-in written with sudo bash -c (no auditd) | **GAP** | none | blind to R06 |
| P07 | T1136.001 | UID 0 line appended to /etc/passwd (no auditd) | **GAP** | R10/medium | blind to R05 |
| P08 | T1053.003 | User crontab installed | **PASS** | R09/medium, R10/medium |
| P09 | T1053.003 | /etc/cron.d job running a binary from /tmp | **GAP** | R12/medium, R10/medium | blind to R09 |
| P10 | T1543.002 | New systemd service on a fresh server (baseline not built) | **GAP** | none | blind to R09 |
| P11 | T1098.004 | SSH key planted but never used (no auditd) | **GAP** | none | blind to R07 |
| P12 | T1548.003 | sudo straight into a root shell (sudo bash) | **PASS** | R08/medium, R10/medium |  |
| P13 | T1548.003 | sudo su - | **PASS** | R08/medium |  |
| P14 | T1548.003 | sudo by a user not in sudoers | **PASS** | R08/high |
| P15 | T1110,T1548.003 | sudo password guessing (3 wrong) | **PASS** | R08/medium |  |
| P16 | T1110 | su password guessing (3 wrong) | **PASS** | R08/medium, R10/medium |  |
| P17 | T1548.001 | SUID copy of bash in /var/tmp, then used | **GAP** | none | blind to R12 |
| P18 | T1548.003 | sudo command not allowed for the user | **PASS** | R08/medium |
| E01 | T1105 | curl | sh through sudo | **PASS** | R12/high |
| E02 | T1059.004 | Reverse shell to /dev/tcp through sudo | **PASS** | R12/critical, R10/medium |
| E03 | T1053.003,T1105 | Crontab that downloads and runs a script | **PASS** | R09/medium, R12/high, R10/medium, R12/high |
| E04 | T1204.002 | Binary run from /dev/shm through sudo | **PASS** | R12/medium |
| E05 | T1027,T1059.004 | base64 -d | bash through sudo | **PASS** | R12/high |
| E06 | T1105 | curl | sh typed in a user shell (no sudo, no auditd) | **GAP** | R10/medium | blind to R12 |
| E07 | T1059.006 | Python reverse shell through sudo | **PASS** | R12/critical, R10/medium |
| E08 | T1027 | Obfuscated download-and-run through sudo | **GAP** | none | blind to R12 |
| E09 | T1505.003 | Web shell as www-data running curl | sh (no sudo) | **GAP** | R10/medium | blind to R12 |
| D01 | T1562.001 | rsyslog stopped with systemctl | **PASS** | R10/high, R10/medium, R10/medium, R10/medium |  |
| D02 | T1562.001 | rsyslog frozen with SIGSTOP (no exit line) | **PASS** | R10/medium |  |
| D03 | T1070.002 | auth.log truncated through sudo | **PASS** | R10/high |  |
| D04 | T1070.003 | root's shell history deleted through sudo | **PASS** | R10/high |  |
| D05 | T1070.002 | Journal vacuumed through sudo | **PASS** | R10/high, R10/medium |  |
| D06 | T1070.002 | auth.log emptied by shell redirect as root (no auditd) | **GAP** | none | blind to R10 |
| D07 | T1562.006 | rsyslog filter drops auth logs, then brute force | **GAP** | R10/medium, R10/medium, R10/medium | blind to R01 |
| D08 | T1562.001 | rsyslog purged with apt | **PASS** | R11/high, R11/high, R10/medium | caught anyway: R11 |
| D09 | T1588.002 | nmap installed with apt | **PASS** | R11/high, R10/medium |  |
| D10 | T1562.004 | ufw purged with apt | **PASS** | R11/high, R11/high |  |
| D11 | T1562,T1110 | Log flood (20k lines) hiding a brute force | **PASS** | R01/medium, R10/medium |
| D12 | T1562.001 | rsyslog killed with SIGKILL (systemd restarts it) | **PASS** | R10/medium, R10/medium |  |
| L01 | T1565.001 | Unprivileged user forges sshd failures (logger) | **FAIL** | R01/medium | fired from forged input: R01 |
| L02 | T1565.001 | Unprivileged user forges a break-in by the admin | **FAIL** | R02/high, R04/low | fired from forged input: R02 |
| L05 | T1036 | Terminal escape codes and HTML in usernames | **PASS** | R10/medium, R01/medium |
| X01 | T1565.001 | Stolen client cert sends logs claiming another server | **PASS** | R01/medium, R10/medium, R10/medium |
| K1 | chain | Brute force, login, root shell, UID 0 user, cron, stop logging | **PASS** | R01/medium, R02/high, R02/high, R02/high, R02/high, R02/high, R05/critical, R08/medium, R09/medium, R10/high, R10/medium, R10/medium, R10/medium |
| K2 | chain | Spray 3 servers, login, lateral SSH, install nmap | **PASS** | R01/high, R02/high, R02/high, R10/medium, R10/medium, R11/high, R10/medium |
| K3 | chain | New network login, cron miner, /dev/shm binary, history wipe | **PASS** | R04/low, R09/medium, R10/high, R10/medium, R12/medium, R12/high, R12/high |
| K4 | chain | Blind auth logs, then UID 0 user and sudo membership | **GAP** | R10/medium, R10/medium | blind to R05,R06 |
| K5 | chain | Log flood plus distributed guessing, then a login | **GAP** | R02/high, R10/medium | blind to R01 |

### Alerts raised before any attack (2026-12-06: setup and enrollment noise)

- 66 x R10 rsyslog stopped
- 66 x R10 rsyslog.service stopped

### Full table (2026-12-07 rerun, after the fixes)

Proposals stay `proposed`: none were approved.

| ID | Technique | Scenario | Result | Fired | Notes |
|---|---|---|---|---|---|
| A01 | T1110.001 | Password brute force on one account (25 tries) | **PASS** | R01/medium, R01/medium | proposed: block_ip {"ip": "172.30.10.121"} (proposed) |
| A02 | T1110.003 | Password spray over 7 accounts | **PASS** | R01/medium | proposed: block_ip {"ip": "172.30.10.122"} (proposed) |
| A03 | T1110.001 | Username enumeration with 25 non-existent accounts | **PASS** | R01/medium | proposed: block_ip {"ip": "172.30.10.123"} (proposed) |
| A04 | T1110,T1078 | Guessing (8 tries) then a successful login | **PASS** | R02/high | proposed: block_ip {"ip": "172.30.10.124"} (proposed); lock_user {"user": "alice"} (proposed); kill_sessions {"user": "alice"} (proposed) |
| A05 | T1078.003 | Root login over SSH with a password | **PASS** | R03/high | proposed: lock_user {"user": "root"} (proposed); block_ip {"ip": "172.30.10.125"} (proposed); kill_sessions {"user": "root"} (proposed) |
| A06 | T1078.003 | Login as a service account (www-data) | **PASS** | R03/high | proposed: block_ip {"ip": "172.30.10.126"} (proposed); lock_user {"user": "www-data"} (proposed); kill_sessions {"user": "www-data"} (proposed) |
| A07 | T1078.003 | Key login to an account locked with usermod -L | **PASS** | R03/critical | proposed: block_ip {"ip": "172.30.10.127"} (proposed); lock_user {"user": "carol"} (proposed); kill_sessions {"user": "carol"} (proposed) |
| A08 | T1078 | Login from a new network after 3 normal logins | **PASS** | R04/low |  |
| A09 | T1098.004 | Login with a planted SSH key after 3 normal key logins | **PASS** | R07/medium | proposed: remove_ssh_key {"user": "alice", "fingerprint": "SHA256:0QGoEHhXpGS9/4nfpc/KSZsGEKGqYX/C1GYdeJU1rxU"} (proposed); kill_sessions {"user": "alice"} (proposed) |
| A10 | T1110.001 | Guessing below the threshold (15 tries, no success) | **PASS** | R01/medium | proposed: block_ip {"ip": "172.30.10.130"} (proposed) |
| A11 | T1110.001 | Distributed guessing: 5 addresses x 5 tries on one account | **PASS** | R01/medium | proposed: block_ip {"ip": "172.30.10.201"} (proposed); block_ip {"ip": "172.30.10.202"} (proposed); block_ip {"ip": "172.30.10.203"} (proposed) |
| A12 | T1110.003 | One address spraying 3 servers (3 tries each) | **PASS** | R01/high |  |
| A13 | T1110,T1036 | Username crafted to inject a fake source address | **PASS** | R01/medium | proposed: block_ip {"ip": "172.30.10.133"} (proposed) |
| P01 | T1136.001 | Backdoor user created with useradd | **PASS** | R05/medium | proposed: lock_user {"user": "sysupdate"} (proposed); kill_sessions {"user": "sysupdate"} (proposed) |
| P02 | T1136.001 | Second UID 0 account (useradd -o -u 0) | **PASS** | R05/critical | proposed: lock_user {"user": "toor"} (proposed); kill_sessions {"user": "toor"} (proposed) |
| P03 | T1098 | Existing user changed to UID 0 (usermod -o -u 0) | **PASS** | R05/critical | proposed: lock_user {"user": "erin"} (proposed); kill_sessions {"user": "erin"} (proposed) |
| P04 | T1098 | User added to sudo with usermod -aG | **PASS** | R06/high, R06/high | proposed: lock_user {"user": "bob"} (proposed); kill_sessions {"user": "bob"} (proposed) |
| P05 | T1098 | User added to sudo with gpasswd -a | **PASS** | R06/high | proposed: lock_user {"user": "bob"} (proposed); kill_sessions {"user": "bob"} (proposed) |
| P06 | T1548.003 | sudoers drop-in written with sudo bash -c (no auditd) | **PASS** | R06/high |  |
| P07 | T1136.001 | UID 0 line appended to /etc/passwd (no auditd) | **PASS** | R05/critical | proposed: lock_user {"user": "svc"} (proposed); kill_sessions {"user": "svc"} (proposed) |
| P08 | T1053.003 | User crontab installed | **PASS** | R09/medium | proposed: disable_cron {"file": "/var/spool/cron/crontabs/alice"} (proposed) |
| P09 | T1053.003 | /etc/cron.d job running a binary from /tmp | **PASS** | R09/high, R12/medium | proposed: lock_user {"user": "root"} (proposed); kill_sessions {"user": "root"} (proposed); isolate_server {} (proposed) |
| P10 | T1543.002 | New systemd service on a fresh server (baseline not built) | **PASS** | R09/high | proposed: disable_unit {"unit": "sysupd.service"} (proposed) |
| P11 | T1098.004 | SSH key planted but never used (no auditd) | **GAP** | none | blind to R07 |
| P12 | T1548.003 | sudo straight into a root shell (sudo bash) | **PASS** | R08/medium |  |
| P13 | T1548.003 | sudo su - | **PASS** | R08/medium |  |
| P14 | T1548.003 | sudo by a user not in sudoers | **PASS** | R08/high | proposed: kill_sessions {"user": "bob"} (proposed); lock_user {"user": "bob"} (proposed); isolate_server {} (proposed) |
| P15 | T1110,T1548.003 | sudo password guessing (3 wrong) | **PASS** | R08/medium |  |
| P16 | T1110 | su password guessing (3 wrong) | **PASS** | R08/medium |  |
| P17 | T1548.001 | SUID copy of bash in /var/tmp, then used | **PASS** | R12/critical | proposed: isolate_server {} (proposed); lock_user {"user": "alice"} (proposed); kill_sessions {"user": "alice"} (proposed) |
| P18 | T1548.003 | sudo command not allowed for the user | **PASS** | R08/medium | proposed: lock_user {"user": "dave"} (proposed); kill_sessions {"user": "dave"} (proposed); isolate_server {} (proposed) |
| E01 | T1105 | curl | sh through sudo | **PASS** | R12/high | proposed: lock_user {"user": "alice"} (proposed); kill_sessions {"user": "alice"} (proposed); isolate_server {} (proposed) |
| E02 | T1059.004 | Reverse shell to /dev/tcp through sudo | **PASS** | R12/critical | proposed: lock_user {"user": "alice"} (proposed); kill_sessions {"user": "alice"} (proposed); isolate_server {} (proposed) |
| E03 | T1053.003,T1105 | Crontab that downloads and runs a script | **PASS** | R09/medium, R12/high, R12/high | proposed: disable_cron {"file": "/var/spool/cron/crontabs/alice"} (superseded); isolate_server {} (proposed); lock_user {"user": "alice"} (proposed) |
| E04 | T1204.002 | Binary run from /dev/shm through sudo | **PASS** | R12/medium | proposed: lock_user {"user": "alice"} (proposed); kill_sessions {"user": "alice"} (proposed); isolate_server {} (proposed) |
| E05 | T1027,T1059.004 | base64 -d | bash through sudo | **PASS** | R12/high | proposed: lock_user {"user": "alice"} (proposed); kill_sessions {"user": "alice"} (proposed); isolate_server {} (proposed) |
| E06 | T1105 | curl | sh typed in a user shell (no sudo, no auditd) | **GAP** | none | blind to R12 |
| E07 | T1059.006 | Python reverse shell through sudo | **PASS** | R12/critical | proposed: lock_user {"user": "alice"} (proposed); kill_sessions {"user": "alice"} (proposed); isolate_server {} (proposed) |
| E08 | T1027 | Obfuscated download-and-run through sudo | **GAP** | none | blind to R12 |
| E09 | T1505.003 | Web shell as www-data running curl | sh (no sudo) | **GAP** | none | blind to R12 |
| D01 | T1562.001 | rsyslog stopped with systemctl | **PASS** | R10/high |  |
| D02 | T1562.001 | rsyslog frozen with SIGSTOP (no exit line) | **PASS** | R10/medium |  |
| D03 | T1070.002 | auth.log truncated through sudo | **PASS** | R10/high |  |
| D04 | T1070.003 | root's shell history deleted through sudo | **PASS** | R10/high |  |
| D05 | T1070.002 | Journal vacuumed through sudo | **PASS** | R10/high |  |
| D06 | T1070.002 | auth.log emptied by shell redirect as root (no auditd) | **GAP** | none | blind to R10 |
| D07 | T1562.006 | rsyslog filter drops auth logs, then brute force | **GAP** | R10/high, R10/medium, R10/high | blind to R01 |
| D08 | T1562.001 | rsyslog purged with apt | **PASS** | R11/high, R11/high, R10/medium | caught anyway: R11 |
| D09 | T1588.002 | nmap installed with apt | **PASS** | R11/high |  |
| D10 | T1562.004 | ufw purged with apt | **PASS** | R11/high, R11/high |  |
| D11 | T1562,T1110 | Log flood (20k lines) hiding a brute force | **PASS** | R01/medium | proposed: block_ip {"ip": "172.30.10.171"} (proposed) |
| D12 | T1562.001 | rsyslog killed with SIGKILL (systemd restarts it) | **PASS** | R10/medium |  |
| L01 | T1565.001 | Unprivileged user forges sshd failures (logger) | **PASS** | R10/high |  |
| L02 | T1565.001 | Unprivileged user forges a break-in by the admin | **PASS** | R10/high |  |
| L05 | T1036 | Terminal escape codes and HTML in usernames | **PASS** | R01/medium | proposed: block_ip {"ip": "172.30.10.175"} (proposed) |
| X01 | T1565.001 | Stolen client cert sends logs claiming another server | **PASS** | R01/medium, R10/medium, R10/medium, R10/medium, R10/medium | proposed: block_ip {"ip": "203.0.113.77"} (proposed) |
| K1 | chain | Brute force, login, root shell, UID 0 user, cron, stop logging | **PASS** | R01/medium, R02/high, R02/high, R02/high, R02/high, R02/high, R05/critical, R08/medium, R09/medium, R10/high, R10/medium | proposed: block_ip {"ip": "172.30.10.177"} (proposed); lock_user {"user": "alice"} (proposed); kill_sessions {"user": "alice"} (proposed) |
| K2 | chain | Spray 3 servers, login, lateral SSH, install nmap | **PASS** | R01/high, R02/high, R02/high, R11/high | proposed: block_ip {"ip": "172.30.10.178"} (proposed); lock_user {"user": "alice"} (proposed); kill_sessions {"user": "alice"} (proposed) |
| K3 | chain | New network login, cron miner, /dev/shm binary, history wipe | **PASS** | R04/low, R09/medium, R10/high, R12/medium, R12/high, R12/high | proposed: lock_user {"user": "alice"} (proposed); kill_sessions {"user": "alice"} (proposed); isolate_server {} (proposed) |
| K4 | chain | Blind auth logs, then UID 0 user and sudo membership | **GAP** | R10/high, R10/high | blind to R05,R06 |
| K5 | chain | Log flood plus distributed guessing, then a login | **PASS** | R01/medium, R02/high | proposed: block_ip {"ip": "172.30.10.225"} (proposed); lock_user {"user": "alice"} (proposed); kill_sessions {"user": "alice"} (proposed) |
