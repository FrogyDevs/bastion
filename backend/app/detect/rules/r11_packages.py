"""R11: offensive tooling installed, security tools removed, or package changes at an
unusual time.

"Usual pattern" baseline, per server, from the last 30 days of package events:
- the UTC hours of day in which package installs/removals have happened;
- the server is only judged once it has package activity on at least
  `baseline_min_days` distinct days, spread over at least `baseline_span_days`.
  New servers with little history are not judged, so enrollment and the first
  setup runs don't flood alerts. Upgrades (unattended-upgrades) are never judged.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import date, datetime, timedelta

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

OFFENSIVE = (
    "nmap", "masscan", "zmap", "hydra", "medusa", "john", "hashcat", "ncat", "netcat-traditional",
    "socat", "metasploit-framework", "sqlmap", "nikto", "aircrack-ng", "responder", "proxychains*",
    "chisel", "tor", "mimikatz", "crackmapexec", "impacket-scripts", "python3-impacket", "dsniff",
    "ettercap*", "gobuster", "dirb", "wfuzz", "ffuf", "sliver", "kali-*",
)  # fmt: skip
SECURITY_TOOLS = ("auditd", "rsyslog", "apparmor", "ufw", "fail2ban", "aide", "openssh-server",
                  "unattended-upgrades", "needrestart")  # fmt: skip
CHANGES = {"package_install", "package_remove", "package_purge", "package_downgrade"}


class Config(RuleConfig):
    offensive_packages: tuple[str, ...] = OFFENSIVE
    security_packages: tuple[str, ...] = SECURITY_TOOLS
    allow_packages: tuple[str, ...] = Field(default=(), description="tenant exceptions, patterns")
    unusual_time: bool = Field(default=True, description="report changes at a new hour of day")
    baseline_min_days: int = Field(default=3, ge=1, le=30)
    baseline_span_days: int = Field(default=7, ge=1, le=29)
    report_within_hours: int = Field(default=24, ge=1, le=720)


class Packages(Rule):
    id = "R11"
    name = "Unusual package change or offensive tooling"
    description = (
        "Known attack tooling was installed, a security tool was removed, or packages were "
        "installed or removed at an hour this server never changes packages."
    )
    mitre = ("T1588.002", "T1562.001", "T1072")  # Obtain Tool, Impair Defenses, Software Deploy
    default_severity = Severity.LOW
    config_model = Config
    event_types = frozenset({*CHANGES, "package_upgrade", "package_reinstall"})
    lookback = timedelta(days=30)

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg: Config = self.config(ctx)
        # Walk in arrival order: a backdated line can't slip in before the history (F6).
        events = sorted(events, key=lambda e: (arrived(e), e.id))
        since = ctx.now - timedelta(hours=cfg.report_within_hours)
        hours: dict[str, set[int]] = defaultdict(set)
        days: dict[str, set[date]] = defaultdict(set)
        first: dict[str, datetime] = {}
        unusual: dict[tuple[str, int], list[EventView]] = defaultdict(list)
        drafts: dict[str, AlertDraft] = {}

        def flag(e: EventView, kind: str, title: str, severity: Severity) -> None:
            pkg = (e.target_package or "?").partition(":")[0]
            op = e.type.removeprefix("package_")
            key = f"{kind}:{e.server_id}:{pkg}:{op}:{bucket(e.time, timedelta(hours=1))}"
            if key in drafts:  # apt and dpkg both log the same change
                drafts[key].evidence.append(e.id)
                return
            drafts[key] = AlertDraft(
                dedup_key=key,
                title=title,
                first_seen=e.time,
                last_seen=e.time,
                entities={
                    "package": pkg,
                    "operation": op,
                    "kind": kind,
                    "version": e.details.get("version") or e.details.get("new_version"),
                    "by_user": e.actor_user,
                    "command": e.command,
                    "servers": [str(e.server_id)],
                },
                evidence=[e.id],
                severity=severity,
                server_id=e.server_id,
            )

        for e in events:
            server = str(e.server_id)
            # apt and dpkg log "name:arch" (nmap:amd64); lists hold bare names.
            pkg = (e.target_package or "").partition(":")[0]
            if not pkg or e.type not in CHANGES:
                continue
            first.setdefault(server, arrived(e))
            recent = arrived(e) >= since
            allowed = matches_any(pkg, cfg.allow_packages)
            if recent and not allowed:
                if e.type == "package_install" and matches_any(pkg, cfg.offensive_packages):
                    flag(e, "offensive", f"Attack tool installed: {display(pkg, 64)}",
                         Severity.HIGH)  # fmt: skip
                elif e.type in ("package_remove", "package_purge") and matches_any(
                    pkg, cfg.security_packages
                ):
                    flag(e, "security_removed", f"Security tool removed: {display(pkg, 64)}",
                         Severity.HIGH)  # fmt: skip
                elif cfg.unusual_time:
                    established = len(days[server]) >= cfg.baseline_min_days and arrived(e) - first[
                        server
                    ] >= timedelta(days=cfg.baseline_span_days)
                    if established and e.time.hour not in hours[server]:
                        unusual[(server, bucket(e.time, timedelta(hours=1)))].append(e)
                        continue  # judged against the history before it, not itself
            hours[server].add(e.time.hour)
            days[server].add(e.time.date())

        out = list(drafts.values())
        for (server, b), group in unusual.items():
            names = sorted({(e.target_package or "?").partition(":")[0] for e in group})
            out.append(
                AlertDraft(
                    dedup_key=f"unusual:{server}:{b}",
                    title=f"{len(names)} package change(s) at an unusual hour "
                    f"({group[0].time:%H}:00 UTC): {display(', '.join(names), 80)}",
                    first_seen=group[0].time,
                    last_seen=group[-1].time,
                    entities={
                        "packages": names[:50],
                        "kind": "unusual_time",
                        "usual_hours": sorted(hours[server]),
                        "servers": [server],
                        "by_user": group[0].actor_user,
                    },
                    evidence=[e.id for e in group],
                    server_id=group[0].server_id,
                )
            )
        return out
