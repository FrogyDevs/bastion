"""Rule framework: the types every detection rule uses (WP-09).

A rule is plain, deterministic code. It reads `EventView`s (a frozen copy of
normalized events, so tests need no database) and returns `AlertDraft`s. The
engine handles loading, per-tenant config, deduplication, storage and audit.

Everything inside an event is untrusted log content. Rules may copy values
into entities and evidence, but never execute or interpolate them into
anything but the alert's display text (which `display()` sanitizes).
"""

from __future__ import annotations

import enum
import fnmatch
import ipaddress
import re
import uuid
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field, IPvAnyNetwork

MITRE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
MAX_EVIDENCE = 100


class Severity(enum.StrEnum):
    # Declaration order is the ranking (also of the Postgres enum).
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class RuleConfig(BaseModel):
    """Per-tenant tunables. Rules subclass this and add thresholds with defaults."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = True
    severity: Severity | None = Field(default=None, description="override the rule's severity")


@dataclass(frozen=True)
class EventView:
    """The fields of a normalized event that rules may read."""

    id: int
    server_id: uuid.UUID
    time: datetime
    type: str
    category: str = ""
    source: str = ""
    outcome: str = "unknown"
    actor_user: str | None = None
    actor_uid: int | None = None
    actor_process: str | None = None
    src_ip: str | None = None
    src_port: int | None = None
    target_user: str | None = None
    target_uid: int | None = None
    target_group: str | None = None
    target_file: str | None = None
    target_unit: str | None = None
    target_package: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    command: str | None = None
    src_country: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    # When Bastion received it (our clock). `time` comes from the log line and a
    # server can backdate it, so report windows use `arrived()` instead (F6).
    received_at: datetime | None = None


@dataclass
class AlertDraft:
    """What a rule found. `dedup_key` identifies "the same finding" across runs."""

    dedup_key: str
    title: str
    first_seen: datetime
    last_seen: datetime
    entities: dict[str, Any]
    evidence: list[int]
    severity: Severity | None = None  # None: the rule's (or tenant's) configured severity
    server_id: uuid.UUID | None = None
    event_count: int = 0

    def __post_init__(self) -> None:
        self.event_count = self.event_count or len(self.evidence)
        self.evidence = sorted(set(self.evidence))[:MAX_EVIDENCE]


@dataclass(frozen=True)
class RuleContext:
    tenant_id: uuid.UUID
    now: datetime
    config: RuleConfig


def display(value: object, limit: int = 64) -> str:
    """Untrusted value for alert titles: printable characters only, capped."""
    text = "".join(c if c.isprintable() else "?" for c in str(value)[: limit * 4])
    return text if len(text) <= limit else text[: limit - 1] + "…"


Networks = tuple[IPvAnyNetwork, ...]


def in_networks(ip: str | None, networks: Networks) -> bool:
    if not ip or not networks:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def network_of(ip: str, prefix_v4: int, prefix_v6: int) -> str:
    """The /prefix network an address belongs to, e.g. 203.0.113.0/24."""
    addr = ipaddress.ip_address(ip)
    prefix = prefix_v4 if addr.version == 4 else prefix_v6
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))


def matches_any(value: str | None, patterns: Sequence[str]) -> bool:
    """Shell-style match (`svc-*`, `/usr/bin/ansible*`) against tenant allowlists."""
    return bool(value) and any(fnmatch.fnmatchcase(str(value), p) for p in patterns)


def arrived(e: EventView) -> datetime:
    """When the event reached Bastion: a time the server cannot backdate."""
    return e.received_at if e.received_at is not None else e.time


def bucket(time: datetime, window: timedelta) -> int:
    """Index of the fixed window `time` falls into (for stable dedup keys)."""
    return int(time.timestamp() // window.total_seconds())


class Rule(ABC):
    id: ClassVar[str]
    name: ClassVar[str]
    description: ClassVar[str]
    mitre: ClassVar[tuple[str, ...]]
    default_severity: ClassVar[Severity]
    version: ClassVar[int] = 1
    config_model: ClassVar[type[RuleConfig]] = RuleConfig
    # The engine only loads events of these types, received within `lookback`.
    event_types: ClassVar[frozenset[str]]
    # Optional: only events with these outcomes (keeps long lookbacks small).
    outcomes: ClassVar[frozenset[str] | None] = None
    lookback: ClassVar[timedelta] = timedelta(minutes=15)

    @abstractmethod
    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        """Return findings for these events (oldest first). Must not raise on odd input."""

    def config(self, ctx: RuleContext) -> Any:
        """The tenant's config, typed as this rule's config model."""
        return ctx.config
