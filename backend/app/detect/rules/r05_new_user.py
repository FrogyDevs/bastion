"""R05: new local user, or a second account with UID 0.

UID 0 is root, whatever the name: a second UID 0 account is a backdoor. New
regular users are a common foothold. New system users (UID below 1000) are
usually created by package installs and are reported at low severity.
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


class Config(RuleConfig):
    ignore_users: tuple[str, ...] = Field(
        default=(), description="planned accounts, shell patterns, e.g. ['svc-*', 'deploy']"
    )
    report_system_users: bool = Field(default=True, description="UID 1-999 at low severity")
    first_regular_uid: int = Field(default=1000, ge=1, le=65535)


class NewUser(Rule):
    id = "R05"
    name = "New local user or second UID 0 account"
    description = "A local account was created, or an account other than root got UID 0."
    mitre = ("T1136.001", "T1098")  # Create Account: Local Account, Account Manipulation
    default_severity = Severity.MEDIUM
    config_model = Config
    event_types = frozenset({"user_created", "user_changed"})
    lookback = timedelta(hours=2)

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg: Config = self.config(ctx)
        drafts = []
        for e in events:
            user, uid = e.target_user, e.target_uid
            if not user:
                continue
            if e.type == "user_changed":
                if str(e.details.get("attribute", "")).upper() != "UID" or uid != 0:
                    continue
                if user == "root":
                    continue
                severity, kind = Severity.CRITICAL, "uid0"
                title = f"Account {display(user, 32)} changed to UID 0"
            elif uid == 0 and user != "root":
                severity, kind = Severity.CRITICAL, "uid0"
                title = f"Second UID 0 account created: {display(user, 32)}"
            elif matches_any(user, cfg.ignore_users):
                continue
            elif uid is not None and uid < cfg.first_regular_uid:
                if not cfg.report_system_users:
                    continue
                severity, kind = Severity.LOW, "system_user"
                title = f"New system user {display(user, 32)} (uid {uid})"
            else:
                severity, kind = Severity.MEDIUM, "user"
                title = f"New local user {display(user, 32)}" + (
                    f" (uid {uid})" if uid is not None else ""
                )
            drafts.append(
                AlertDraft(
                    dedup_key=f"event:{e.id}",
                    title=title,
                    first_seen=e.time,
                    last_seen=e.time,
                    # What WP-19 needs to lock the account again.
                    entities={
                        "user": user,
                        "uid": uid,
                        "kind": kind,
                        "home": e.details.get("home"),
                        "shell": e.details.get("shell"),
                        "servers": [str(e.server_id)],
                    },
                    evidence=[e.id],
                    severity=severity,
                    server_id=e.server_id,
                )
            )
        return drafts
