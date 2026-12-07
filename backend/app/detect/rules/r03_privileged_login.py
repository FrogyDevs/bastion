"""R03: root login over SSH, or login by a service or disabled account.

- `root` logs in over SSH (unless from an allowed admin network).
- A service account logs in (www-data, postgres, ...): these should never have
  interactive sessions.
- An account that was locked or deleted on that server (seen within the
  lookback) logs in anyway, e.g. with an SSH key left behind.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta

from pydantic import Field

from app.detect.base import (
    AlertDraft,
    EventView,
    Networks,
    Rule,
    RuleConfig,
    RuleContext,
    Severity,
    arrived,
    display,
    in_networks,
)

SERVICE_ACCOUNTS = (
    "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy",
    "www-data", "backup", "list", "irc", "gnats", "nobody", "_apt", "messagebus", "syslog",
    "sshd", "postgres", "mysql", "redis", "nginx", "apache", "tomcat", "jenkins", "git",
    "systemd-network", "systemd-resolve", "systemd-timesync", "uuidd", "tcpdump", "dnsmasq",
)  # fmt: skip


class Config(RuleConfig):
    allow_root_from: Networks = Field(
        default=(), description="admin networks allowed to log in as root"
    )
    service_accounts: tuple[str, ...] = SERVICE_ACCOUNTS
    allow_users: tuple[str, ...] = Field(
        default=("bastion",), description="accounts never reported (Bastion's own executor)"
    )
    report_within_hours: int = Field(default=24, ge=1, le=720)


class PrivilegedLogin(Rule):
    id = "R03"
    name = "Root, service or disabled account login"
    description = (
        "SSH login as root, as a service account, or as an account that was locked or "
        "deleted on that server."
    )
    mitre = ("T1078.003", "T1021.004")  # Valid Accounts: Local Accounts, Remote Services: SSH
    default_severity = Severity.HIGH
    config_model = Config
    event_types = frozenset({"ssh_login", "user_locked", "user_unlocked", "user_deleted",
                             "user_created"})  # fmt: skip
    outcomes = frozenset({"success"})
    lookback = timedelta(days=30)

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg: Config = self.config(ctx)
        # Walk in arrival order: a backdated line can't slip in before the history (F6).
        events = sorted(events, key=lambda e: (arrived(e), e.id))
        since = ctx.now - timedelta(hours=cfg.report_within_hours)
        disabled: dict[tuple[str, str], EventView] = {}  # (server, user) -> lock/delete event
        drafts = []
        for e in events:
            if e.type != "ssh_login":
                if e.target_user:
                    key = (str(e.server_id), e.target_user)
                    if e.type in ("user_locked", "user_deleted"):
                        disabled[key] = e
                    else:  # unlocked, or re-created
                        disabled.pop(key, None)
                continue
            user = e.actor_user
            if not user or user in cfg.allow_users or arrived(e) < since:
                continue
            ip = e.src_ip or "unknown address"
            reason = None
            evidence = [e.id]
            if user == "root":
                if not in_networks(e.src_ip, cfg.allow_root_from):
                    reason = "root"
                    title = f"Root login over SSH from {ip}"
            elif (lock := disabled.get((str(e.server_id), user))) is not None:
                reason = "disabled_account"
                evidence.insert(0, lock.id)
                state = "deleted" if lock.type == "user_deleted" else "locked"
                title = f"SSH login by {state} account {display(user, 32)} from {ip}"
            elif user in cfg.service_accounts or user.startswith(("_", "systemd-")):
                reason = "service_account"
                title = f"SSH login by service account {display(user, 32)} from {ip}"
            if reason is None:
                continue
            drafts.append(
                AlertDraft(
                    dedup_key=f"event:{e.id}",
                    title=title,
                    first_seen=e.time,
                    last_seen=e.time,
                    entities={
                        "user": user,
                        "src_ip": e.src_ip,
                        "servers": [str(e.server_id)],
                        "reason": reason,
                        "method": e.details.get("method"),
                        "key_fingerprint": e.details.get("key_fingerprint"),
                    },
                    evidence=evidence,
                    severity=Severity.CRITICAL if reason == "disabled_account" else None,
                    server_id=e.server_id,
                )
            )
        return drafts
