"""R01: SSH brute force and password spray.

Failed SSH logins, counted in fixed windows:
- from one address: many attempts against one account (brute force), against
  many accounts (password spray), or against several servers of the tenant;
- from one address, slowly: many attempts over an hour or a day, each 10-minute
  window staying under the threshold;
- against one existing account on one server from several addresses (distributed guessing:
  an attacker rotating addresses to stay under the per-address threshold).
  Only accounts that exist count (sshd says "invalid user" for the others), and
  root is left out by default: internet-facing servers see single root attempts
  from botnets all day, and any root login is reported by R03 anyway.

The last two close F4 of the 2026-12-06 attack simulation (5 addresses x 5
tries, and 15 tries in a burst, both went unseen with only the per-address count).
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

HOUR = timedelta(hours=1)
DAY = timedelta(days=1)


class Config(RuleConfig):
    window_minutes: int = Field(default=10, ge=1, le=60)
    attempts: int = Field(default=10, ge=2, description="failed attempts from one address")
    spray_users: int = Field(default=5, ge=2, description="distinct accounts from one address")
    spray_servers: int = Field(default=3, ge=2, description="distinct servers from one address")
    hour_attempts: int = Field(
        default=30, ge=2, description="failed attempts from one address within an hour"
    )
    day_attempts: int = Field(
        default=20, ge=2, description="failed attempts from one address within a day (UTC)"
    )
    account_attempts: int = Field(
        default=10, ge=2, description="failed attempts on one account, all addresses together"
    )
    account_sources: int = Field(
        default=3, ge=2, description="distinct addresses failing on one account"
    )
    account_ignore_users: tuple[str, ...] = Field(
        default=("root",), description="accounts left out of the distributed count"
    )
    ignore_src: Networks = Field(default=(), description="e.g. monitoring or scanner addresses")


def _attempts(group: Sequence[EventView]) -> int:
    # sshd logs "Invalid user x" and "Failed password for invalid user x" for one
    # attempt; counting the larger of the two avoids counting it twice.
    failed = sum(1 for e in group if e.type == "ssh_login")
    invalid = sum(1 for e in group if e.type == "ssh_invalid_user")
    return max(failed, invalid)


class SshBruteForce(Rule):
    id = "R01"
    name = "SSH brute force / password spray"
    description = (
        "Many failed SSH logins within a few minutes: from one address against one account, "
        "many accounts or several servers, or against one account from several addresses."
    )
    mitre = ("T1110.001", "T1110.003")  # Password Guessing, Password Spraying
    default_severity = Severity.MEDIUM
    config_model = Config
    event_types = frozenset({"ssh_login", "ssh_invalid_user"})
    outcomes = frozenset({"failure"})
    lookback = timedelta(hours=25)  # the day count; failures only, so the load stays small

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg: Config = self.config(ctx)
        window = timedelta(minutes=cfg.window_minutes)
        considered = [e for e in events if e.src_ip and not in_networks(e.src_ip, cfg.ignore_src)]
        covered: set[int] = set()  # ids of events already in a per-address alert
        drafts = self._per_source(considered, cfg, window, covered)
        drafts += self._slow(considered, HOUR, cfg.hour_attempts, "an hour", covered)
        drafts += self._slow(considered, DAY, cfg.day_attempts, "a day", covered)
        drafts += self._per_account(considered, cfg, window)
        return drafts

    def _per_source(
        self, events: Sequence[EventView], cfg: Config, window: timedelta, covered: set[int]
    ) -> list[AlertDraft]:
        """Bursts from one address, on two window grids half a window apart.

        A burst shorter than half a window always falls whole into a window of one
        grid, so a boundary can't split it below the threshold (A12 of the
        2026-12-07 live run: 9 tries on 3 servers across xx:00). The second grid only
        reports groups the first did not; `covered` collects the reported ids.
        """
        drafts = []
        for grid, offset in (("", timedelta(0)), ("+", window / 2)):
            groups: dict[tuple[str, int], list[EventView]] = defaultdict(list)
            for e in events:
                groups[(str(e.src_ip), bucket(e.time - offset, window))].append(e)
            for (ip, b), group in groups.items():
                if grid and any(e.id in covered for e in group):
                    continue
                draft = self._burst(ip, f"{ip}:{cfg.window_minutes}m{grid}:{b}", group, cfg)
                if draft is not None:
                    covered.update(draft.evidence)
                    drafts.append(draft)
        return drafts

    def _burst(
        self, ip: str, key: str, group: Sequence[EventView], cfg: Config
    ) -> AlertDraft | None:
        attempts = _attempts(group)
        users = sorted({e.actor_user for e in group if e.actor_user})
        servers = sorted({str(e.server_id) for e in group})
        spray = len(users) >= cfg.spray_users and attempts >= cfg.spray_users
        wide = len(servers) >= cfg.spray_servers and attempts >= cfg.spray_servers
        if not (attempts >= cfg.attempts or spray or wide):
            return None
        if wide:
            title = f"SSH attack from {ip} on {len(servers)} servers ({attempts} attempts)"
        elif spray:
            title = f"SSH password spray from {ip}: {len(users)} accounts, {attempts} attempts"
        else:
            target = display(users[0], 32) if users else "unknown account"
            title = f"SSH brute force from {ip} on {target}: {attempts} attempts"
        severity = Severity.HIGH if wide or attempts >= cfg.attempts * 10 else Severity.MEDIUM
        return self._draft(
            key, title, group, attempts, severity, src_ip=ip, users=users, servers=servers
        )

    def _slow(
        self,
        events: Sequence[EventView],
        period: timedelta,
        threshold: int,
        label: str,
        covered: set[int],
    ) -> list[AlertDraft]:
        """Per address over a longer fixed period; skips addresses already reported in it.

        `covered` holds the ids of events already in an alert and grows with this one's.
        """
        groups: dict[tuple[str, int], list[EventView]] = defaultdict(list)
        for e in events:
            groups[(str(e.src_ip), bucket(e.time, period))].append(e)
        drafts = []
        for (ip, b), group in groups.items():
            attempts = _attempts(group)
            if attempts < threshold or any(e.id in covered for e in group):
                continue
            covered.update(e.id for e in group)
            users = sorted({e.actor_user for e in group if e.actor_user})
            servers = sorted({str(e.server_id) for e in group})
            title = f"Slow SSH guessing from {ip}: {attempts} attempts in {label}"
            key = f"{ip}:{int(period.total_seconds() // 3600)}h:{b}"
            drafts.append(
                self._draft(
                    key,
                    title,
                    group,
                    attempts,
                    Severity.MEDIUM,
                    src_ip=ip,
                    users=users,
                    servers=servers,
                )
            )
        return drafts

    def _per_account(
        self, events: Sequence[EventView], cfg: Config, window: timedelta
    ) -> list[AlertDraft]:
        groups: dict[tuple[str, str, int], list[EventView]] = defaultdict(list)
        for e in events:
            if (
                e.type == "ssh_login"
                and e.actor_user
                and not e.details.get("invalid_user")
                and e.actor_user not in cfg.account_ignore_users
            ):
                groups[(str(e.server_id), e.actor_user, bucket(e.time, window))].append(e)
        drafts = []
        for (server, user, b), group in groups.items():
            ips = sorted({str(e.src_ip) for e in group})
            if len(ips) < cfg.account_sources:
                continue
            attempts = _attempts(group)
            if attempts < cfg.account_attempts:
                continue
            servers = sorted({str(e.server_id) for e in group})
            title = (
                f"Distributed SSH guessing on {display(user, 32)}: {attempts} attempts "
                f"from {len(ips)} addresses"
            )
            severity = Severity.HIGH if len(ips) >= cfg.account_sources * 3 else Severity.MEDIUM
            drafts.append(
                self._draft(
                    f"account:{server}:{user}:{cfg.window_minutes}m:{b}",
                    title,
                    group,
                    attempts,
                    severity,
                    src_ips=ips[:50],
                    source_count=len(ips),
                    users=[user],
                    servers=servers,
                )
            )
        return drafts

    @staticmethod
    def _draft(
        key: str,
        title: str,
        group: Sequence[EventView],
        attempts: int,
        severity: Severity,
        *,
        users: list[str],
        servers: list[str],
        **extra: object,
    ) -> AlertDraft:
        return AlertDraft(
            dedup_key=key,
            title=title,
            first_seen=group[0].time,
            last_seen=group[-1].time,
            entities={
                **extra,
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
