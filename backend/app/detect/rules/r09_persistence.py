"""R09: persistence through systemd units or cron.

Signals:
- auditd watch `bastion_persistence`: a write to /etc/systemd/system/,
  /etc/cron.d/ or /var/spool/cron/ (needs `enroll.sh --with-auditd`);
- a crontab replaced or deleted (`crontab -e`, `crontab file`), from cron's log;
- a systemd service started for the first time on a server with enough history
  (rolling 30-day baseline of started units per server);
- a sudo command line that writes a cron, unit or init file
  (`sudo bash -c '... > /etc/cron.d/x'`): without auditd the command is the only
  trace (F5 of the 2026-12-06 attack simulation).
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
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
    display,
    matches_any,
)
from app.detect.commands import writes_under

PERSISTENCE_KEY = "bastion_persistence"
CRONTAB_CHANGES = {"crontab_replace", "crontab_delete"}  # END EDIT is followed by REPLACE
PERSISTENCE_PATHS = (
    "/etc/cron.d", "/etc/crontab", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly",
    "/etc/cron.monthly", "/var/spool/cron", "/etc/systemd/system", "/lib/systemd/system",
    "/usr/lib/systemd/system", "/etc/init.d", "/etc/rc.local", "/etc/profile.d",
    "/etc/update-motd.d",
)  # fmt: skip

# Units that come and go on any Debian/Ubuntu server.
TRANSIENT_UNITS = (
    "*.scope", "*.slice", "*.timer", "*.mount", "*.socket", "*.device", "*.target", "*.path",
    "session-*", "user@*.service", "user-runtime-dir@*.service", "run-*", "apt-*",
    "dpkg-db-backup.service", "man-db.service", "logrotate.service", "e2scrub*", "fstrim.service",
    "motd-news.service", "systemd-*", "bastion-heartbeat.service", "phpsessionclean.service",
    "certbot.service", "sysstat*", "update-notifier*", "fwupd*", "ua-*", "snapd*", "packagekit*",
    "unattended-upgrades*", "plocate-updatedb.service", "mlocate.service", "dbus-*",
    "getty@*", "serial-getty@*", "modprobe@*", "ssh.service", "sshd.service", "cron.service",
)  # fmt: skip


class Config(RuleConfig):
    ignore_units: tuple[str, ...] = Field(default=TRANSIENT_UNITS, description="patterns")
    extra_ignore_units: tuple[str, ...] = Field(default=(), description="tenant additions")
    ignore_exes: tuple[str, ...] = Field(
        default=("/usr/bin/dpkg", "/usr/bin/apt*"), description="writers of unit/cron files"
    )
    ignore_users: tuple[str, ...] = ()
    baseline_days: int = Field(
        default=7, ge=1, le=29, description="server history needed before new units are reported"
    )
    report_within_hours: int = Field(default=24, ge=1, le=720)


class Persistence(Rule):
    id = "R09"
    name = "New or changed systemd unit or cron job"
    description = (
        "A unit or cron file was written, a crontab was replaced, or a service started for "
        "the first time on an established server."
    )
    mitre = ("T1543.002", "T1053.003")  # Systemd Service, Scheduled Task: Cron
    default_severity = Severity.MEDIUM
    config_model = Config
    event_types = frozenset({"file_access", "unit_started", "sudo_command", *CRONTAB_CHANGES})
    outcomes = frozenset({"success"})
    lookback = timedelta(days=30)

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg: Config = self.config(ctx)
        # Walk in arrival order: a backdated line can't slip in before the history (F6).
        events = sorted(events, key=lambda e: (arrived(e), e.id))
        since = ctx.now - timedelta(hours=cfg.report_within_hours)
        ignore_units = (*cfg.ignore_units, *cfg.extra_ignore_units)
        first_seen: dict[str, datetime] = {}  # server -> earliest event (history depth)
        known_units: dict[str, set[str]] = defaultdict(set)
        drafts = []

        def add(e: EventView, key: str, title: str, entities: dict[str, object],
                severity: Severity | None = None) -> None:  # fmt: skip
            drafts.append(
                AlertDraft(
                    dedup_key=key,
                    title=title,
                    first_seen=e.time,
                    last_seen=e.time,
                    entities={**entities, "servers": [str(e.server_id)]},
                    evidence=[e.id],
                    severity=severity,
                    server_id=e.server_id,
                )
            )

        # History depth by arrival, so a backdated line can't make a server look new (F6).
        for e in events:
            server = str(e.server_id)
            first_seen[server] = min(first_seen.get(server, arrived(e)), arrived(e))
        for e in events:
            server = str(e.server_id)
            recent = arrived(e) >= since
            if e.type == "file_access":
                if e.details.get("audit_key") != PERSISTENCE_KEY or not recent:
                    continue
                if matches_any(e.actor_process, cfg.ignore_exes):
                    continue
                if matches_any(e.actor_user, cfg.ignore_users):
                    continue
                path = e.target_file or "?"
                kind = "cron" if "cron" in path else "systemd"
                add(e, f"event:{e.id}", f"{kind} file written: {display(path, 80)}",
                    {"file": path, "by_user": e.actor_user, "process": e.actor_process,
                     "kind": f"{kind}_file"}, Severity.HIGH)  # fmt: skip
            elif e.type == "sudo_command":
                change = writes_under(e.command, PERSISTENCE_PATHS)
                if change is None or not recent or matches_any(e.actor_user, cfg.ignore_users):
                    continue
                kind = "cron" if "cron" in change.path else "systemd"
                title = f"{kind} file written with sudo: {display(change.path, 80)}"
                add(e, f"event:{e.id}", title,
                    {"file": change.path, "by_user": e.actor_user, "process": change.program,
                     "command": e.command, "kind": f"{kind}_file", "signal": "sudo"},
                    Severity.HIGH)  # fmt: skip
            elif e.type in CRONTAB_CHANGES:
                if not recent or matches_any(e.actor_user, cfg.ignore_users):
                    continue
                owner = e.target_user or e.actor_user or "?"
                verb = "deleted" if e.type == "crontab_delete" else "changed"
                # The crontab content is not logged; WP-19 reads it on the server before undo.
                add(e, f"event:{e.id}", f"crontab of {display(owner, 32)} {verb}",
                    {"user": owner, "by_user": e.actor_user, "kind": e.type})  # fmt: skip
            elif e.type == "unit_started" and e.target_unit:
                unit = e.target_unit
                if matches_any(unit, ignore_units):
                    continue
                is_new = unit not in known_units[server]
                known_units[server].add(unit)
                established = arrived(e) - first_seen[server] >= timedelta(days=cfg.baseline_days)
                if is_new and established and recent:
                    add(e, f"unit:{server}:{unit}",
                        f"New service started: {display(unit, 80)}",
                        {"unit": unit, "kind": "new_unit",
                         "description": e.details.get("description")})  # fmt: skip
        return drafts
