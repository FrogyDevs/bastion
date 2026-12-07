"""R07: SSH authorized_keys changed, or a login with an unknown key.

Two signals:
1. auditd watch `bastion_ssh_keys` (root's ~/.ssh) reports a write to
   authorized_keys (needs `enroll.sh --with-auditd`).
2. Without auditd (and for other users' keys): a public-key login with a key
   fingerprint not seen for that user in the last 30 days, once the user has
   enough key logins to compare with.
"""

from __future__ import annotations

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
    arrived,
    display,
    matches_any,
)

KEYS_KEY = "bastion_ssh_keys"


class Config(RuleConfig):
    ignore_users: tuple[str, ...] = ("bastion",)
    ignore_exes: tuple[str, ...] = Field(default=(), description="e.g. config management agents")
    min_history_logins: int = Field(default=3, ge=1)
    report_within_hours: int = Field(default=24, ge=1, le=720)


def _owner(path: str) -> str | None:
    """Account whose keys a path belongs to: /root/.ssh/... -> root, /home/x/.ssh/... -> x."""
    if path.startswith("/root/"):
        return "root"
    parts = path.split("/")
    if len(parts) > 3 and parts[1] == "home":
        return parts[2]
    return None


class SshKeys(Rule):
    id = "R07"
    name = "SSH authorized key changed or unknown key used"
    description = (
        "An authorized_keys file was written, or a user logged in with an SSH key not seen "
        "for them before."
    )
    mitre = ("T1098.004",)  # Account Manipulation: SSH Authorized Keys
    default_severity = Severity.HIGH
    config_model = Config
    event_types = frozenset({"file_access", "ssh_login"})
    outcomes = frozenset({"success"})
    lookback = timedelta(days=30)

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg: Config = self.config(ctx)
        # Walk in arrival order: a backdated line can't slip in before the history (F6).
        events = sorted(events, key=lambda e: (arrived(e), e.id))
        since = ctx.now - timedelta(hours=cfg.report_within_hours)
        known: dict[str, set[str]] = defaultdict(set)
        key_logins: dict[str, int] = defaultdict(int)
        drafts = []
        for e in events:
            if e.type == "file_access":
                path = e.target_file or ""
                if e.details.get("audit_key") != KEYS_KEY or "authorized_keys" not in path:
                    continue
                owner = _owner(path)
                if arrived(e) < since or matches_any(e.actor_process, cfg.ignore_exes):
                    continue
                if matches_any(owner, cfg.ignore_users):
                    continue
                drafts.append(
                    AlertDraft(
                        dedup_key=f"event:{e.id}",
                        title=f"SSH authorized_keys changed: {display(path, 80)}",
                        first_seen=e.time,
                        last_seen=e.time,
                        entities={
                            "user": owner,
                            "file": path,
                            "by_user": e.actor_user,
                            "process": e.actor_process,
                            "signal": "auditd",
                            "servers": [str(e.server_id)],
                        },
                        evidence=[e.id],
                        server_id=e.server_id,
                    )
                )
                continue

            fingerprint = e.details.get("key_fingerprint")
            user = e.actor_user
            if e.details.get("method") != "publickey" or not fingerprint or not user:
                continue
            fp = str(fingerprint)
            if (
                fp not in known[user]
                and key_logins[user] >= cfg.min_history_logins
                and arrived(e) >= since
                and not matches_any(user, cfg.ignore_users)
            ):
                drafts.append(
                    AlertDraft(
                        dedup_key=f"key:{user}:{fp}",
                        title=f"SSH login for {display(user, 32)} with a new key {display(fp, 60)}",
                        first_seen=e.time,
                        last_seen=e.time,
                        # Fingerprint and type identify the key line for removal (WP-19).
                        entities={
                            "user": user,
                            "key_fingerprint": fp,
                            "key_type": e.details.get("key_type"),
                            "src_ip": e.src_ip,
                            "known_keys": len(known[user]),
                            "signal": "fingerprint",
                            "servers": [str(e.server_id)],
                        },
                        evidence=[e.id],
                        severity=Severity.MEDIUM,
                        server_id=e.server_id,
                    )
                )
            known[user].add(fp)
            key_logins[user] += 1
        return drafts
