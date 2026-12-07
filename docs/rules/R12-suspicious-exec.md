# R12 Suspicious command execution

- **Code:** `backend/app/detect/rules/r12_suspicious_exec.py`
- **MITRE ATT&CK:** T1059.004 Command and Scripting Interpreter: Unix Shell, T1105 Ingress Tool Transfer, T1204.002 User Execution: Malicious File
- **Severity:** critical for reverse shells and setuid files in temp dirs; high for download-and-execute and other setuid changes; medium for temp-dir binaries
- **Events:** `process_exec` (auditd EXECVE), `sudo_command`, `cron_job_run`

Matches the **parsed** command line and executable path against fixed regular
expressions. Nothing from a log is ever executed, evaluated or passed to a
shell. Text is capped at 4 KiB before matching, and the patterns use bounded
character classes (no nested repetition), so hostile input can't make matching
slow.

| Kind | Examples |
|---|---|
| reverse shell | `/dev/tcp/host/port`, `nc … -e /bin/sh`, `socat … exec:`, `mkfifo … \| nc`, `python -c '…socket…dup2…'` |
| download and execute | `curl … \| sh`, `wget -qO- … \| sudo bash`, `base64 -d \| bash`, `wget … -O /tmp/x && chmod +x` |
| temp-dir binary | executable or argv[0] under `/tmp`, `/var/tmp`, `/dev/shm`, `/run/shm`. One alert per program, server and day |
| setuid or setgid bit | `chmod u+s`, `g+s`, `4755`, `2755` (also inside `sh -c`), run with sudo or seen by auditd. High; critical when the file is in a temp dir |

## Coverage

- **With auditd:** every command run by a logged-in user (`bastion_exec`, auid ≥
  1000). The auditd exec rules don't record services, so a web shell running
  as `www-data` from nginx is only seen when it goes through sudo or cron.
- **Without auditd:** sudo commands and cron jobs only.
- A shell pipeline typed interactively (`curl … | sh` at a prompt) runs as two
  separate processes with no shared command line. Only `sh -c '…'` forms
  (scripts, cron, sudo, many exploits) show the whole pipeline.

## Known limitations

- Benign: vendor installers (`curl https://get.docker.com | sh`), Go builds and
  AppImages in /tmp (ignored by default), admins testing with netcat. Tune with
  `ignore_commands`, `ignore_exes` and `ignore_users`.
- Obfuscated commands (variables, `$IFS`, eval of decoded strings) can evade
  fixed patterns.
