"""R01: SSH brute force and password spray.

Many failed SSH logins from one source address in a fixed window: against one
account (brute force), against many accounts (password spray), or against
several servers of the same tenant.
"""

from __future__ import annotations

from collections import defaultdict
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
    bucket,
    display,
    in_networks,
)


class Config(RuleConfig):
    window_minutes: int = Field(default=10, ge=1, le=60)
    attempts: int = Field(default=20, ge=2, description="failed attempts from one address")
    spray_users: int = Field(default=5, ge=2, description="distinct accounts from one address")
    spray_servers: int = Field(default=3, ge=2, description="distinct servers from one address")
    ignore_src: Networks = Field(default=(), description="e.g. monitoring or scanner addresses")


class SshBruteForce(Rule):
    id = "R01"
    name = "SSH brute force / password spray"
    description = (
        "Many failed SSH logins from one address within a few minutes, against one account, "
        "many accounts or several servers."
    )
    mitre = ("T1110.001", "T1110.003")  # Password Guessing, Password Spraying
    default_severity = Severity.MEDIUM
    config_model = Config
    event_types = frozenset({"ssh_login", "ssh_invalid_user"})
    outcomes = frozenset({"failure"})
    lookback = timedelta(minutes=70)

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg: Config = self.config(ctx)
        window = timedelta(minutes=cfg.window_minutes)
        groups: dict[tuple[str, int], list[EventView]] = defaultdict(list)
        for e in events:
            if e.src_ip and not in_networks(e.src_ip, cfg.ignore_src):
                groups[(e.src_ip, bucket(e.time, window))].append(e)

        drafts = []
        for (ip, b), group in groups.items():
            # sshd logs "Invalid user x" and "Failed password for invalid user x" for one
            # attempt; counting the larger of the two avoids counting it twice.
            failed = sum(1 for e in group if e.type == "ssh_login")
            invalid = sum(1 for e in group if e.type == "ssh_invalid_user")
            attempts = max(failed, invalid)
            users = sorted({e.actor_user for e in group if e.actor_user})
            servers = sorted({str(e.server_id) for e in group})
            spray = len(users) >= cfg.spray_users and attempts >= cfg.spray_users
            wide = len(servers) >= cfg.spray_servers and attempts >= cfg.spray_servers
            if not (attempts >= cfg.attempts or spray or wide):
                continue
            if wide:
                title = f"SSH attack from {ip} on {len(servers)} servers ({attempts} attempts)"
            elif spray:
                title = f"SSH password spray from {ip}: {len(users)} accounts, {attempts} attempts"
            else:
                target = display(users[0], 32) if users else "unknown account"
                title = f"SSH brute force from {ip} on {target}: {attempts} attempts"
            severity = Severity.HIGH if wide or attempts >= cfg.attempts * 10 else Severity.MEDIUM
            drafts.append(
                AlertDraft(
                    dedup_key=f"{ip}:{cfg.window_minutes}m:{b}",
                    title=title,
                    first_seen=group[0].time,
                    last_seen=group[-1].time,
                    entities={
                        "src_ip": ip,
                        "users": users[:20],
                        "user_count": len(users),
                        "servers": servers,
                        "attempts": attempts,
                    },
                    evidence=[e.id for e in group],
                    event_count=attempts,
                    severity=severity,
                    server_id=group[0].server_id if len(servers) == 1 else None,
                )
            )
        return drafts
