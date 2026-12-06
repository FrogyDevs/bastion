"""R10: defense evasion. Logging stopped, logs tampered with, or a server gone silent.

Folds in the R00 demo rule (WP-09). Signals:
- rsyslog reports it is exiting (`logging_stopped`);
- systemd stops or fails a logging/audit unit (rsyslog, auditd, journald);
- auditd `bastion_log_tamper`: a logged-in user truncates, deletes or renames a
  file under /var/log (logrotate runs without a login uid and is not matched);
- commands that wipe audit rules, logs or shell history (auditd exec, sudo);
- Bastion's own silence check (`server_silent`): no logs past the threshold.
  This one does not depend on the server telling us anything.
- the heartbeat reports log lines journald dropped before rsyslog forwarded
  them (`log_lines_lost`): a burst of noise can hide an attack in the gap.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import timedelta

from pydantic import Field

from app.detect.base import (
    AlertDraft,
    EventView,
    Rule,
    RuleConfig,
    RuleContext,
    Severity,
    display,
    matches_any,
)

TAMPER_KEY = "bastion_log_tamper"
LOGGING_UNITS = ("rsyslog.service", "auditd.service", "systemd-journald.service", "syslog.service")

# Matched on the parsed command line only; nothing here is ever executed.
WIPE_COMMANDS = [
    (re.compile(r"(^|/)auditctl\s+(-D\b|-e\s*0\b)"), "audit rules removed or auditing disabled"),
    (re.compile(r"(^|/)(shred|truncate|wipe|srm)\s[^\n]{0,400}/var/log/"), "log file wiped"),
    (re.compile(r"(^|/)rm\s[^\n]{0,400}/var/log/(auth|syslog|secure|audit|wtmp|btmp|lastlog)"),
     "system log deleted"),
    (re.compile(r"(^|/)journalctl\s[^\n]{0,200}--(vacuum-time|vacuum-size|rotate)"),
     "journal vacuumed"),
    (re.compile(r"(^|/)(shred|rm|truncate)\s[^\n]{0,200}\.(bash|zsh)_history"),
     "shell history wiped"),
    (re.compile(r"(^|/)systemctl\s+(stop|disable|mask|kill)\s[^\n]{0,200}(rsyslog|auditd|journald)"),
     "logging service stopped by command"),
]  # fmt: skip


class Config(RuleConfig):
    logging_units: tuple[str, ...] = LOGGING_UNITS
    ignore_users: tuple[str, ...] = Field(default=(), description="e.g. a log-shipping account")
    ignore_exes: tuple[str, ...] = Field(
        default=("/usr/sbin/logrotate", "/usr/bin/dpkg"), description="patterns"
    )
    report_silence: bool = True
    report_lost_lines: bool = True


def wipe_reason(command: str | None) -> str | None:
    if not command:
        return None
    text = command[:4096]
    for pattern, reason in WIPE_COMMANDS:
        if pattern.search(text):
            return reason
    return None


class DefenseEvasion(Rule):
    id = "R10"
    name = "Logging stopped, logs tampered with, or server silent"
    description = (
        "Logging or auditing was stopped, log files were wiped, or a server stopped sending "
        "logs. Attackers do this to hide; it also happens during upgrades and reboots."
    )
    mitre = ("T1562.001", "T1070.002", "T1070.003")  # Disable Tools, Clear Logs, Clear History
    default_severity = Severity.MEDIUM
    config_model = Config
    event_types = frozenset({"logging_stopped", "unit_stopped", "unit_failed", "file_access",
                             "process_exec", "sudo_command", "server_silent",
                             "log_lines_lost"})  # fmt: skip
    lookback = timedelta(hours=2)

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg: Config = self.config(ctx)
        drafts = []

        def add(e: EventView, kind: str, title: str, severity: Severity | None,
                **extra: object) -> None:  # fmt: skip
            drafts.append(
                AlertDraft(
                    dedup_key=f"event:{e.id}",
                    title=title,
                    first_seen=e.time,
                    last_seen=e.time,
                    entities={"kind": kind, "servers": [str(e.server_id)], **extra},
                    evidence=[e.id],
                    severity=severity,
                    server_id=e.server_id,
                )
            )

        for e in events:
            if matches_any(e.actor_user, cfg.ignore_users):
                continue
            if e.type == "logging_stopped":
                add(e, "rsyslog_stopped", "rsyslog stopped", None)
            elif e.type in ("unit_stopped", "unit_failed"):
                unit = e.target_unit
                if unit in cfg.logging_units:
                    verb = "failed" if e.type == "unit_failed" else "stopped"
                    add(e, "logging_unit", f"{display(unit, 64)} {verb}", None, unit=unit)
            elif e.type == "server_silent":
                if cfg.report_silence:
                    quiet = int(e.details.get("quiet_s") or 0)
                    add(e, "silent", f"Server silent for {quiet // 60} min", None,
                        quiet_s=quiet, threshold_s=e.details.get("threshold_s"))  # fmt: skip
            elif e.type == "file_access":
                if e.details.get("audit_key") != TAMPER_KEY:
                    continue
                if matches_any(e.actor_process, cfg.ignore_exes):
                    continue
                path = e.target_file or "/var/log/?"
                syscall = str(e.details.get("syscall") or "")
                add(e, "log_tampered", f"Log file changed by {display(e.actor_user or '?', 32)}:"
                    f" {display(path, 80)}", Severity.HIGH, file=path, by_user=e.actor_user,
                    process=e.actor_process, syscall=syscall)  # fmt: skip
            elif e.type in ("process_exec", "sudo_command"):
                reason = wipe_reason(e.command)
                if reason and not matches_any(e.actor_process, cfg.ignore_exes):
                    add(e, "wipe_command", f"{reason}: {display(e.command, 80)}", Severity.HIGH,
                        command=e.command, by_user=e.actor_user)  # fmt: skip
        # Heartbeats report drops over a 15-minute window, so several reports cover the
        # same loss: one alert per server and hour, with the largest count seen.
        lost: dict[tuple[str, str], list[EventView]] = {}
        for e in events:
            if e.type == "log_lines_lost" and cfg.report_lost_lines:
                lost.setdefault((str(e.server_id), e.time.strftime("%Y%m%d%H")), []).append(e)
        for (server, hour), group in lost.items():
            peak = max(int(e.details.get("missed") or 0) for e in group)
            drafts.append(
                AlertDraft(
                    dedup_key=f"lines_lost:{server}:{hour}",
                    title=f"Server dropped {peak} log lines before forwarding them",
                    first_seen=min(e.time for e in group),
                    last_seen=max(e.time for e in group),
                    entities={"kind": "lines_lost", "servers": [server], "missed": peak},
                    evidence=[e.id for e in group],
                    server_id=group[0].server_id,
                )
            )
        return drafts
