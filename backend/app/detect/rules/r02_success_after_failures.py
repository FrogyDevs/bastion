"""R02: successful SSH login after repeated failures from the same address.

A strong sign that a guessing attack worked.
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
    display,
    in_networks,
)


class Config(RuleConfig):
    failures: int = Field(default=5, ge=1, description="failed attempts before the success")
    window_minutes: int = Field(default=30, ge=1, le=120)
    ignore_src: Networks = ()


class SuccessAfterFailures(Rule):
    id = "R02"
    name = "SSH login after repeated failures"
    description = "A successful SSH login from an address that failed several times shortly before."
    mitre = ("T1110", "T1078")  # Brute Force, Valid Accounts
    default_severity = Severity.HIGH
    config_model = Config
    event_types = frozenset({"ssh_login"})
    lookback = timedelta(hours=3)

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg: Config = self.config(ctx)
        window = timedelta(minutes=cfg.window_minutes)
        by_ip: dict[str, list[EventView]] = defaultdict(list)
        for e in events:
            if e.src_ip and not in_networks(e.src_ip, cfg.ignore_src):
                by_ip[e.src_ip].append(e)

        drafts = []
        for ip, group in by_ip.items():
            failures = [e for e in group if e.outcome == "failure"]
            for ok in (e for e in group if e.outcome == "success"):
                # (time, id): failures logged in the same second as the success still count.
                before = [
                    f
                    for f in failures
                    if ok.time - window <= f.time and (f.time, f.id) < (ok.time, ok.id)
                ]
                if len(before) < cfg.failures:
                    continue
                user = ok.actor_user or "unknown"
                same_user = sum(1 for f in before if f.actor_user == ok.actor_user)
                drafts.append(
                    AlertDraft(
                        dedup_key=f"event:{ok.id}",
                        title=(
                            f"SSH login as {display(user, 32)} from {ip} "
                            f"after {len(before)} failed attempts"
                        ),
                        first_seen=before[0].time,
                        last_seen=ok.time,
                        entities={
                            "src_ip": ip,
                            "user": ok.actor_user,
                            "servers": [str(ok.server_id)],
                            "failures": len(before),
                            "failures_same_user": same_user,
                            "method": ok.details.get("method"),
                        },
                        evidence=[f.id for f in before[-99:]] + [ok.id],
                        event_count=len(before) + 1,
                        severity=Severity.CRITICAL if user == "root" else None,
                        server_id=ok.server_id,
                    )
                )
        return drafts
