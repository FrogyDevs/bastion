"""R04: SSH login for a user from a network that user has not logged in from before.

History is the tenant's successful SSH logins of the last `history_days` (all
servers). Addresses are compared by network (/24 for IPv4, /64 for IPv6 by
default) so a dynamic address inside the same provider range is not "new".
Users without earlier logins are not reported: there is nothing to compare to.
Country comparison is added with offline enrichment (WP-15).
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
    arrived,
    display,
    in_networks,
    network_of,
)

HISTORY = timedelta(days=30)


class Config(RuleConfig):
    history_days: int = Field(default=30, ge=1, le=30)
    min_history_logins: int = Field(default=3, ge=1, description="logins needed before alerting")
    report_within_hours: int = Field(default=24, ge=1, le=720)
    prefix_v4: int = Field(default=24, ge=8, le=32)
    prefix_v6: int = Field(default=64, ge=16, le=128)
    ignore_src: Networks = Field(default=(), description="e.g. the company VPN ranges")
    ignore_users: tuple[str, ...] = ("bastion",)
    new_country: bool = Field(
        default=True, description="medium severity when the country is new too (needs geo data)"
    )


class NewSource(Rule):
    id = "R04"
    name = "SSH login from a new network"
    description = "A user logs in over SSH from a network they have not used in recent weeks."
    mitre = ("T1078",)  # Valid Accounts
    default_severity = Severity.LOW
    config_model = Config
    event_types = frozenset({"ssh_login"})
    outcomes = frozenset({"success"})
    lookback = HISTORY

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg: Config = self.config(ctx)
        # Walk in arrival order: a backdated line can't slip in before the history (F6).
        events = sorted(events, key=lambda e: (arrived(e), e.id))
        since = ctx.now - timedelta(hours=cfg.report_within_hours)
        history_start = ctx.now - timedelta(days=cfg.history_days)
        known: dict[str, set[str]] = defaultdict(set)
        logins: dict[str, int] = defaultdict(int)
        countries: dict[str, set[str]] = defaultdict(set)
        new_countries: dict[tuple[str, str], str] = {}
        findings: dict[tuple[str, str], list[EventView]] = {}
        for e in events:
            user, ip = e.actor_user, e.src_ip
            if not user or not ip or user in cfg.ignore_users or arrived(e) < history_start:
                continue
            try:
                net = network_of(ip, cfg.prefix_v4, cfg.prefix_v6)
            except ValueError:
                continue
            is_new = net not in known[user] and logins[user] >= cfg.min_history_logins
            cc = e.src_country
            if (user, net) in findings:
                findings[(user, net)].append(e)  # repeat logins from the same new network
            elif is_new and arrived(e) >= since and not in_networks(ip, cfg.ignore_src):
                findings[(user, net)] = [e]
                # Only judged when the history has countries (geo data present).
                if cfg.new_country and cc and countries[user] and cc not in countries[user]:
                    new_countries[(user, net)] = cc
            known[user].add(net)
            logins[user] += 1
            if cc:
                countries[user].add(cc)

        drafts = []
        for (user, net), group in findings.items():
            first = group[0]
            country = new_countries.get((user, net))
            title = f"SSH login for {display(user, 32)} from new network {net}"
            if country:
                title += f" in a new country ({country})"
            drafts.append(
                AlertDraft(
                    dedup_key=f"{user}:{net}",
                    title=title,
                    first_seen=first.time,
                    last_seen=group[-1].time,
                    entities={
                        "user": user,
                        "src_ip": first.src_ip,
                        "network": net,
                        "servers": sorted({str(e.server_id) for e in group}),
                        "known_networks": len(known[user]) - 1,
                        "country": first.src_country,
                        "new_country": country is not None,
                    },
                    evidence=[e.id for e in group],
                    severity=Severity.MEDIUM if user == "root" or country else None,
                    server_id=first.server_id,
                )
            )
        return drafts
