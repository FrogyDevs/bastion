"""What an incident lets the response touch: targets taken from its alerts.

Only values that appear in the incident's own alerts can become action
parameters, and each target is bound to the server the alert came from. The
policy engine re-checks every proposed action against these targets, so a
proposal (from code today, from a model later) cannot reach outside the
incident.
"""

from __future__ import annotations

import posixpath
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from app.respond.actions import (
    CRON_FILE_RE,
    FINGERPRINT_RE,
    UNIT_RE,
    USERNAME_RE,
    IpParams,
    TargetKind,
)

SPOOL = "/var/spool/cron/crontabs/"


@dataclass(frozen=True)
class Target:
    kind: TargetKind
    rule_id: str
    server_id: uuid.UUID
    value: tuple[str, ...]  # (ip,), (user,), (user, fingerprint), (file,), (unit,), ()
    alert_id: int


def _ip(v: Any) -> str | None:
    try:
        return IpParams(ip=str(v)).ip if v else None
    except ValueError:
        return None


def _user(v: Any) -> str | None:
    return v if isinstance(v, str) and USERNAME_RE.fullmatch(v) else None


def from_alert(rule_id: str, entities: Mapping[str, Any], server_id: uuid.UUID | None,
               alert_id: int) -> list[Target]:  # fmt: skip
    if server_id is None:
        return []
    out: list[Target] = [Target("server", rule_id, server_id, (), alert_id)]

    def add(kind: TargetKind, *value: str | None) -> None:
        if all(value):
            out.append(Target(kind, rule_id, server_id, tuple(v for v in value if v), alert_id))

    add("ip", _ip(entities.get("src_ip")))
    for ip in entities.get("src_ips") or []:
        add("ip", _ip(ip))
    user = _user(entities.get("user"))
    if rule_id != "R01":  # R01's "user" is an account that was *tried*, never one that acted
        add("user", user)
    fp = entities.get("key_fingerprint")
    if user and isinstance(fp, str) and FINGERPRINT_RE.fullmatch(fp):
        add("ssh_key", user, fp)
    kind = str(entities.get("kind") or "")
    path = entities.get("file")
    if kind == "cron_file" and isinstance(path, str) and CRON_FILE_RE.fullmatch(path):
        add("cron_file", path)
    if kind.startswith("crontab_") and user:
        add("cron_file", SPOOL + user)
    unit = entities.get("unit")
    if kind == "systemd_file" and isinstance(path, str):
        unit = posixpath.basename(path)
    if isinstance(unit, str) and UNIT_RE.fullmatch(unit):
        add("unit", unit)
    return out


def collect(alerts: Iterable[tuple[str, Mapping[str, Any], uuid.UUID | None, int]]) -> list[Target]:
    seen: dict[tuple[str, str, uuid.UUID, tuple[str, ...]], Target] = {}  # per rule: planner
    for rule_id, entities, server_id, alert_id in alerts:
        for t in from_alert(rule_id, entities, server_id, alert_id):
            seen.setdefault((t.kind, t.rule_id, t.server_id, t.value), t)
    return list(seen.values())
