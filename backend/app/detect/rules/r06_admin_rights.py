"""R06: user added to an admin group, or sudoers changed.

- `group_member_added` for `sudo`, `admin`, `wheel`, `root` (configurable).
- A write to /etc/sudoers or /etc/sudoers.d/ (auditd watch `bastion_sudoers`;
  needs `enroll.sh --with-auditd`).
- A sudo command line that writes the sudoers or group files
  (`sudo bash -c 'echo ... > /etc/sudoers.d/x'`, `sudo visudo`): without auditd
  the command is the only trace (F5 of the 2026-12-06 attack simulation).
"""

from __future__ import annotations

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
from app.detect.commands import writes_under

SUDOERS_KEY = "bastion_sudoers"
SUDOERS_PATHS = ("/etc/sudoers", "/etc/sudoers.d")
GROUP_PATHS = ("/etc/group", "/etc/gshadow")


class Config(RuleConfig):
    admin_groups: tuple[str, ...] = ("sudo", "admin", "wheel", "root")
    ignore_users: tuple[str, ...] = Field(default=(), description="planned admins, patterns")
    ignore_exes: tuple[str, ...] = Field(
        default=("/usr/bin/dpkg",),
        description="programs whose sudoers writes are expected (package upgrades, config mgmt)",
    )


class AdminRights(Rule):
    id = "R06"
    name = "Admin group membership or sudoers change"
    description = "An account was added to an admin group, or the sudo configuration was changed."
    mitre = ("T1098", "T1548.003")  # Account Manipulation, Abuse Elevation: Sudo and Sudo Caching
    default_severity = Severity.HIGH
    config_model = Config
    event_types = frozenset({"group_member_added", "file_access", "sudo_command"})
    lookback = timedelta(hours=2)

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg: Config = self.config(ctx)
        drafts = []
        for e in events:
            if e.type == "group_member_added":
                group, user = e.target_group, e.target_user
                if group not in cfg.admin_groups or not user:
                    continue
                if matches_any(user, cfg.ignore_users):
                    continue
                title = f"{display(user, 32)} added to admin group {display(group, 32)}"
                entities = {"user": user, "group": group, "by_user": e.actor_user}
            elif e.details.get("audit_key") == SUDOERS_KEY:
                if matches_any(e.actor_process, cfg.ignore_exes):
                    continue
                if matches_any(e.actor_user, cfg.ignore_users):
                    continue
                path = e.target_file or "/etc/sudoers"
                who = display(e.actor_user or "unknown user", 32)
                title = f"sudoers changed: {display(path, 80)} by {who}"
                entities = {
                    "file": path,
                    "by_user": e.actor_user,
                    "process": e.actor_process,
                }
            elif e.type == "sudo_command" and e.outcome == "success":
                change = writes_under(e.command, SUDOERS_PATHS) or writes_under(
                    e.command, GROUP_PATHS
                )
                if change is None or matches_any(e.actor_user, cfg.ignore_users):
                    continue
                what = "group file" if change.path.startswith(GROUP_PATHS) else "sudoers"
                who = display(e.actor_user or "unknown user", 32)
                title = f"{what} changed with sudo: {display(change.path, 80)} by {who}"
                entities = {
                    "file": change.path,
                    "by_user": e.actor_user,
                    "process": change.program,
                    "command": e.command,
                    "signal": "sudo",
                }
            else:
                continue
            drafts.append(
                AlertDraft(
                    dedup_key=f"event:{e.id}",
                    title=title,
                    first_seen=e.time,
                    last_seen=e.time,
                    entities={**entities, "servers": [str(e.server_id)]},
                    evidence=[e.id],
                    server_id=e.server_id,
                )
            )
        return drafts
