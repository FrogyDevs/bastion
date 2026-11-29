"""R08: suspicious privilege use.

- "user NOT in sudoers" (someone tries sudo without the right);
- repeated sudo or su authentication failures by one user in a window;
- sudo commands that are not allowed for the user;
- sudo straight into an interactive root shell (sudo bash, sudo su -, sudo -i).
"""

from __future__ import annotations

import posixpath
from collections import defaultdict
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
    bucket,
    display,
    matches_any,
)

SHELLS = ("sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh", "su")
FAILURE_TYPES = {"sudo_auth_failed", "sudo_password_required"}


def is_shell(command: str | None, shells: Sequence[str]) -> bool:
    if not command:
        return False
    parts = command.split()
    name = posixpath.basename(parts[0])
    if name not in shells:
        return False
    # "bash -c 'one command'" is a one-off, not an interactive shell.
    return "-c" not in parts[1:]


class Config(RuleConfig):
    failures: int = Field(default=3, ge=1, description="sudo/su failures by one user per window")
    window_minutes: int = Field(default=10, ge=1, le=60)
    shells: tuple[str, ...] = SHELLS
    allow_shell_users: tuple[str, ...] = Field(
        default=(), description="admins who routinely open root shells, patterns"
    )
    ignore_users: tuple[str, ...] = ()


class PrivilegeMisuse(Rule):
    id = "R08"
    name = "Suspicious privilege use"
    description = (
        "sudo by a user not in sudoers, repeated sudo/su failures, disallowed sudo commands, "
        "or sudo into an interactive root shell."
    )
    mitre = ("T1548.003", "T1078.003")
    default_severity = Severity.MEDIUM
    config_model = Config
    event_types = frozenset({"sudo_command", "sudo_auth_failed", "sudo_password_required",
                             "sudo_not_in_sudoers", "sudo_command_not_allowed", "su"})  # fmt: skip
    lookback = timedelta(minutes=70)

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg: Config = self.config(ctx)
        window = timedelta(minutes=cfg.window_minutes)
        failures: dict[tuple[str, str, int], list[EventView]] = defaultdict(list)
        drafts = []

        def single(e: EventView, kind: str, title: str, severity: Severity | None) -> None:
            drafts.append(
                AlertDraft(
                    dedup_key=f"event:{e.id}",
                    title=title,
                    first_seen=e.time,
                    last_seen=e.time,
                    entities={
                        "user": e.actor_user,
                        "run_as": e.target_user,
                        "command": e.command,
                        "kind": kind,
                        "servers": [str(e.server_id)],
                    },
                    evidence=[e.id],
                    severity=severity,
                    server_id=e.server_id,
                )
            )

        for e in events:
            user = e.actor_user
            if not user or matches_any(user, cfg.ignore_users):
                continue
            who = display(user, 32)
            if e.type == "sudo_not_in_sudoers":
                single(
                    e, "not_in_sudoers", f"{who} is not in sudoers but tried sudo", Severity.HIGH
                )
            elif e.type == "sudo_command_not_allowed":
                single(e, "not_allowed", f"sudo command not allowed for {who}", None)
            elif e.type == "sudo_command":
                if is_shell(e.command, cfg.shells) and not matches_any(user, cfg.allow_shell_users):
                    target = display(e.target_user or "root", 32)
                    single(e, "root_shell", f"{who} opened an interactive {target} shell with sudo",
                           None)  # fmt: skip
            elif e.type in FAILURE_TYPES or (e.type == "su" and e.outcome == "failure"):
                tool = "su" if e.type == "su" else "sudo"
                failures[(user, tool, bucket(e.time, window))].append(e)

        for (user, tool, b), group in failures.items():
            count = sum(max(1, int(e.details.get("attempts") or 1)) for e in group)
            if count < cfg.failures:
                continue
            servers = sorted({str(e.server_id) for e in group})
            drafts.append(
                AlertDraft(
                    dedup_key=f"{tool}-failures:{user}:{cfg.window_minutes}m:{b}",
                    title=f"{count} failed {tool} attempts by {display(user, 32)}",
                    first_seen=group[0].time,
                    last_seen=group[-1].time,
                    entities={
                        "user": user,
                        "kind": f"{tool}_failures",
                        "attempts": count,
                        "servers": servers,
                    },
                    evidence=[e.id for e in group],
                    event_count=count,
                    server_id=group[0].server_id if len(servers) == 1 else None,
                )
            )
        return drafts
