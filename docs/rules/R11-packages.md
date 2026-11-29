# R11 Unusual package change or offensive tooling

- **Code:** `backend/app/detect/rules/r11_packages.py`
- **MITRE ATT&CK:** T1588.002 Obtain Capabilities: Tool, T1562.001 Impair Defenses, T1072 Software Deployment Tools
- **Severity:** high for offensive tools and removed security tools; low for unusual timing
- **Events:** `package_install`, `package_remove`, `package_purge`, `package_downgrade` (apt and dpkg logs, 30-day lookback)

Reports:

- **offensive tooling installed:** nmap, masscan, hydra, john, hashcat, ncat,
  socat, metasploit, sqlmap, nikto, responder, proxychains, chisel, tor,
  impacket, gobuster, ffuf, kali-* and others (`offensive_packages`);
- **security tool removed or purged:** auditd, rsyslog, apparmor, ufw,
  fail2ban, aide, openssh-server, unattended-upgrades, needrestart
  (`security_packages`);
- **change at an unusual hour:** installs, removals and downgrades in a UTC hour
  in which this server has never changed packages in the last 30 days. One
  alert per server and hour, listing the packages.

apt and dpkg both log each change. They are merged into one alert. Entities
keep the package, operation, version and, from apt, the requesting user and
command line.

## Baseline ("usual pattern")

Per server, from the 30-day lookback: the set of UTC hours of day in which
package changes happened. A server is judged only when it has package changes
on at least `baseline_min_days` (3) distinct days, spread over at least
`baseline_span_days` (7). New servers and first setup runs therefore produce no
timing alerts. Upgrades and reinstalls (unattended-upgrades) never count as
unusual, and they don't widen the baseline.

## Known limitations

- Hours are UTC, not the customer's local time. The baseline is per hour of
  day, so a change one hour after the usual window is "unusual".
- Tools copied in as binaries, pip/npm packages, snaps and containers are not
  package events. R12 catches binaries run from temp directories.
- Benign: security teams using nmap or tcpdump (`allow_packages`), and
  one-off maintenance at a new time (low severity on purpose).
