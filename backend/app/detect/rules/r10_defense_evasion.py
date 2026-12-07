"""R10: defense evasion. Logging stopped, logs tampered with, or a server gone silent.

Folds in the R00 demo rule (WP-09). Signals:
- rsyslog reports it is exiting (`logging_stopped`);
- systemd stops or fails a logging/audit unit (rsyslog, auditd, journald);
- auditd `bastion_log_tamper`: a logged-in user truncates, deletes or renames a
  file under /var/log (logrotate runs without a login uid and is not matched);
- commands that wipe audit rules, logs or shell history, or that rewrite the
  logging configuration (auditd exec, sudo);
- Bastion's own silence check (`server_silent`): no logs past the threshold.
  This one does not depend on the server telling us anything.
- the heartbeat reports log lines journald dropped before rsyslog forwarded
  them (`log_lines_lost`): a burst of noise can hide an attack in the gap.

Added after the 2026-12-06 attack simulation:
- `log_forged` (F1): a non-root process wrote a line as a root-only program
  (`logger -t sshd ...`); the line itself is never parsed as that program.
- `log_stream_blocked` (F2): heartbeat canaries on auth/authpriv/cron stopped
  arriving while heartbeats still do: a filter on the server drops them.
- `heartbeat_missing` (F2): heartbeats stopped while other lines still arrive.
- `logging_config_changed` (F2): the hash of the server's rsyslog/journald
  config in the heartbeat changed.
- `server_enrolled` (F3): enrolling restarts rsyslog, so "rsyslog stopped" right
  after an enrollment is expected and not reported. The enrollment time comes
  from Bastion's own records, never from log content.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta

from pydantic import Field

from app.detect.base import (
    AlertDraft,
    EventView,
    Rule,
    RuleConfig,
    RuleContext,
    Severity,
    arrived,
    bucket,
    display,
    matches_any,
)
from app.detect.commands import writes_under

TAMPER_KEY = "bastion_log_tamper"
LOGGING_UNITS = ("rsyslog.service", "auditd.service", "systemd-journald.service", "syslog.service")
LOGGING_CONFIG_PATHS = (
    "/etc/rsyslog.conf", "/etc/rsyslog.d", "/etc/systemd/journald.conf",
    "/etc/systemd/journald.conf.d", "/etc/audit", "/etc/bastion", "/etc/logrotate.d/rsyslog",
    "/etc/systemd/system/bastion-heartbeat.timer", "/etc/systemd/system/bastion-heartbeat.service",
)  # fmt: skip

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
    (re.compile(r"(^|/)systemctl\s+(stop|disable|mask|kill)\s[^\n]{0,200}(rsyslog|auditd|journald|"
                r"bastion-heartbeat)"),
     "logging service stopped by command"),
]  # fmt: skip

STREAM_TYPES = {"log_stream_blocked", "heartbeat_missing", "logging_config_changed"}
STOP_TYPES = {"logging_stopped", "unit_stopped", "unit_failed"}
# A clean stop, as `enroll.sh` restarting rsyslog produces. A crash or kill (`unit_failed`)
# is never excused by the enrollment grace (D12 of the 2026-12-07 live run).
CLEAN_STOP_TYPES = {"logging_stopped", "unit_stopped"}


class Config(RuleConfig):
    logging_units: tuple[str, ...] = LOGGING_UNITS
    ignore_users: tuple[str, ...] = Field(default=(), description="e.g. a log-shipping account")
    ignore_exes: tuple[str, ...] = Field(
        default=("/usr/sbin/logrotate", "/usr/bin/dpkg"), description="patterns"
    )
    report_silence: bool = True
    report_lost_lines: bool = True
    enroll_grace_minutes: int = Field(
        default=2,  # enroll.sh restarts rsyslog seconds after the certificate is issued
        ge=0,
        le=60,
        description="rsyslog restarts this long after enrolling are expected",
    )


def wipe_reason(command: str | None) -> str | None:
    if not command:
        return None
    text = command[:4096]
    for pattern, reason in WIPE_COMMANDS:
        if pattern.search(text):
            return reason
    if (change := writes_under(text, LOGGING_CONFIG_PATHS)) is not None:
        return f"logging configuration changed ({change.path})"
    return None


class DefenseEvasion(Rule):
    id = "R10"
    name = "Logging stopped, logs tampered with, or server silent"
    description = (
        "Logging or auditing was stopped, filtered or reconfigured, log files were wiped, log "
        "lines were forged, or a server stopped sending logs. Attackers do this to hide; some of "
        "it also happens during upgrades and reboots."
    )
    # Disable Tools, Indicator Blocking, Clear Logs, Clear History, Stored Data Manipulation
    mitre = ("T1562.001", "T1562.006", "T1070.002", "T1070.003", "T1565.001")
    default_severity = Severity.MEDIUM
    config_model = Config
    event_types = frozenset({*STOP_TYPES, "file_access", "process_exec", "sudo_command",
                             "server_silent", "log_lines_lost", "log_forged", "server_enrolled",
                             *STREAM_TYPES})  # fmt: skip
    lookback = timedelta(hours=2)

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg: Config = self.config(ctx)
        drafts = []
        grace = timedelta(minutes=cfg.enroll_grace_minutes)
        enrolled: dict[str, list[datetime]] = defaultdict(list)
        for e in events:
            if e.type == "server_enrolled" and e.source == "bastion":
                enrolled[str(e.server_id)].append(e.time)

        def after_enrollment(e: EventView) -> bool:
            at = arrived(e)
            return any(t <= at <= t + grace for t in enrolled.get(str(e.server_id), ()))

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
            if e.type in CLEAN_STOP_TYPES and after_enrollment(e):
                continue  # enroll.sh restarts rsyslog (F3)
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
            elif e.type in STREAM_TYPES and e.source == "bastion":
                self._stream(e, add)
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
        drafts += self._forged(events)
        if cfg.report_lost_lines:
            drafts += self._lost(events)
        return drafts

    @staticmethod
    def _stream(e: EventView, add: Callable[..., None]) -> None:
        if e.type == "log_stream_blocked":
            facilities = [str(f) for f in e.details.get("facilities") or []][:8]
            names = ", ".join(display(f, 16) for f in facilities) or "some facilities"
            add(e, "stream_blocked", f"Log lines on {names} are not arriving (filtered on the "
                "server?)", Severity.HIGH, facilities=facilities)  # fmt: skip
        elif e.type == "heartbeat_missing":
            add(e, "heartbeat_missing", "Bastion heartbeat stopped while other logs still arrive",
                Severity.HIGH, last_heartbeat_at=e.details.get("last_heartbeat_at"))  # fmt: skip
        elif e.type == "logging_config_changed":
            add(e, "config_changed", "Logging configuration changed on the server",
                Severity.MEDIUM, previous=e.details.get("previous"),
                current=e.details.get("current"))  # fmt: skip

    @staticmethod
    def _forged(events: Sequence[EventView]) -> list[AlertDraft]:
        # One alert per server, sending uid and hour: a forger usually writes many lines.
        groups: dict[tuple[str, int | None, int], list[EventView]] = defaultdict(list)
        for e in events:
            if e.type == "log_forged":
                groups[(str(e.server_id), e.actor_uid, bucket(e.time, timedelta(hours=1)))].append(
                    e
                )
        drafts = []
        for (server, uid, b), group in groups.items():
            programs = sorted({str(e.actor_process) for e in group if e.actor_process})[:10]
            claimed = sorted({str(e.details.get("claimed")) for e in group
                              if e.details.get("claimed")})[:10]  # fmt: skip
            names = ", ".join(display(p, 24) for p in programs) or "a system program"
            drafts.append(
                AlertDraft(
                    dedup_key=f"forged:{server}:{uid}:{b}",
                    title=f"Process with uid {uid} wrote {len(group)} log line(s) as {names}",
                    first_seen=group[0].time,
                    last_seen=group[-1].time,
                    entities={
                        "kind": "forged_log",
                        "uid": uid,
                        "programs": programs,
                        "claimed": claimed,
                        "servers": [server],
                    },
                    evidence=[e.id for e in group],
                    severity=Severity.HIGH,
                    server_id=group[0].server_id,
                )
            )
        return drafts

    @staticmethod
    def _lost(events: Sequence[EventView]) -> list[AlertDraft]:
        # Heartbeats report drops over a 15-minute window, so several reports cover the
        # same loss: one alert per server and hour, with the largest count seen.
        lost: dict[tuple[str, str], list[EventView]] = {}
        for e in events:
            if e.type == "log_lines_lost":
                lost.setdefault((str(e.server_id), e.time.strftime("%Y%m%d%H")), []).append(e)
        drafts = []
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
