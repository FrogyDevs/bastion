"""Server and user context for incidents (WP-15).

Server context is configured by the admin (role, criticality, maintenance
windows, admin networks). User context is derived from the tenant's own
events: admin rights, usual source addresses and countries, and whether the
account is protected (root, `bastion`, break-glass accounts from the tenant
setting `protected_accounts`). Protected accounts are also what the policy
engine (WP-18) refuses to act on.
"""

from __future__ import annotations

import re
import uuid
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, IPvAnyNetwork, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.repositories import SettingRepository
from app.core.tenancy import TENANT_OPTION
from app.models import Event, Server

PROTECTED_SETTING = "protected_accounts"
DEFAULT_PROTECTED = ("root", "bastion")
ADMIN_GROUPS = ("sudo", "admin", "wheel", "root")
HISTORY = timedelta(days=30)
_ACCOUNT = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\$?$")
ROLES = ("web", "mail", "db", "file", "app", "dns", "proxy", "backup", "monitoring", "other")
CRITICALITY = ("low", "normal", "high", "critical")
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_WINDOW = re.compile(r"^(?P<days>[a-z]{3}(?:-[a-z]{3})?(?:,[a-z]{3}(?:-[a-z]{3})?)*) "
                     r"(?P<start>\d{2}:\d{2})-(?P<end>\d{2}:\d{2})$")  # fmt: skip


class MaintenanceWindow(BaseModel):
    """Weekly window in UTC, e.g. 'sun 02:00-04:00' or 'mon-fri 22:00-23:30'."""

    model_config = ConfigDict(frozen=True)
    spec: str

    @field_validator("spec")
    @classmethod
    def _valid(cls, v: str) -> str:
        v = v.strip().lower()
        m = _WINDOW.match(v)
        if not m:
            raise ValueError("expected e.g. 'sun 02:00-04:00' or 'mon-fri 22:00-23:30'")
        for part in m["days"].split(","):
            for d in part.split("-"):
                if d not in DAYS:
                    raise ValueError(f"unknown day {d!r}")
        for t in (m["start"], m["end"]):
            h, mi = int(t[:2]), int(t[3:])
            if h > 23 or mi > 59:
                raise ValueError(f"bad time {t}")
        return v

    def _parts(self) -> tuple[str, str, str]:
        m = _WINDOW.match(self.spec)
        if m is None:  # unreachable: validated on construction
            raise ValueError(self.spec)
        return m["days"], m["start"], m["end"]

    def days(self) -> set[int]:
        spec_days = self._parts()[0]
        out: set[int] = set()
        for part in spec_days.split(","):
            a, _, b = part.partition("-")
            i, j = DAYS.index(a), DAYS.index(b or a)
            k = i
            while True:
                out.add(k)
                if k == j:
                    break
                k = (k + 1) % 7
        return out

    def contains(self, at: datetime) -> bool:
        _, start, end = self._parts()
        minute = at.hour * 60 + at.minute
        s = int(start[:2]) * 60 + int(start[3:])
        e = int(end[:2]) * 60 + int(end[3:])
        today = at.weekday()
        if s <= e:
            return today in self.days() and s <= minute < e
        # Over midnight: the part after midnight belongs to the previous day's window.
        return (today in self.days() and minute >= s) or (
            (today - 1) % 7 in self.days() and minute < e
        )


class ServerContext(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    role: str | None = Field(default=None)
    criticality: str = "normal"
    maintenance_windows: tuple[MaintenanceWindow, ...] = ()
    admin_networks: tuple[IPvAnyNetwork, ...] = ()

    @field_validator("role")
    @classmethod
    def _role(cls, v: str | None) -> str | None:
        if v is not None and v not in ROLES:
            raise ValueError(f"role must be one of {', '.join(ROLES)}")
        return v

    @field_validator("criticality")
    @classmethod
    def _crit(cls, v: str) -> str:
        if v not in CRITICALITY:
            raise ValueError(f"criticality must be one of {', '.join(CRITICALITY)}")
        return v

    @classmethod
    def of(cls, server: Server) -> ServerContext:
        return cls.model_validate(
            {
                "role": server.role,
                "criticality": server.criticality,
                "maintenance_windows": [{"spec": s} for s in server.maintenance_windows or []],
                "admin_networks": server.admin_networks or [],
            }
        )

    def in_maintenance(self, at: datetime) -> bool:
        return any(w.contains(at) for w in self.maintenance_windows)

    def as_dict(self, at: datetime | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {
            "role": self.role,
            "criticality": self.criticality,
            "maintenance_windows": [w.spec for w in self.maintenance_windows],
            "admin_networks": [str(n) for n in self.admin_networks],
        }
        if at is not None:
            out["in_maintenance"] = self.in_maintenance(at)
        return out


def protected_accounts(session: Session, tenant_id: uuid.UUID) -> tuple[str, ...]:
    stored = SettingRepository(session, tenant_id).get_value(PROTECTED_SETTING, None)
    extra = [str(u) for u in stored] if isinstance(stored, list) else []
    return tuple(dict.fromkeys([*DEFAULT_PROTECTED, *extra]))


@dataclass(frozen=True)
class UserContext:
    user: str
    protected: bool
    admin: bool  # in an admin group (last change seen) or ran sudo successfully
    sudo_commands_30d: int
    usual_src_ips: tuple[str, ...]
    usual_countries: tuple[str, ...]
    logins_30d: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "protected": self.protected,
            "admin": self.admin,
            "sudo_commands_30d": self.sudo_commands_30d,
            "usual_src_ips": list(self.usual_src_ips),
            "usual_countries": list(self.usual_countries),
            "logins_30d": self.logins_30d,
        }


def user_context(
    session: Session,
    tenant_id: uuid.UUID,
    user: str,
    now: datetime,
    *,
    before: datetime | None = None,
    protected: tuple[str, ...] | None = None,
) -> UserContext:
    """What Bastion knows about `user` from this tenant's events of the last 30 days.

    `before` excludes events at or after that time, so the attack itself doesn't
    count as "usual".
    """
    opt = {TENANT_OPTION: tenant_id}
    since = now - HISTORY
    until = before or now
    logins = session.execute(
        select(Event.src_ip, Event.src_country)
        .where(Event.type == "ssh_login", Event.outcome == "success", Event.actor_user == user,
               Event.time >= since, Event.time < until)
        .order_by(Event.time.desc())
        .limit(1000),
        execution_options=opt,
    ).all()  # fmt: skip
    ips = Counter(str(ip) for ip, _ in logins if ip is not None)
    countries = Counter(c for _, c in logins if c)
    sudo = session.scalar(
        select(func.count()).select_from(Event)
        .where(Event.type == "sudo_command", Event.outcome == "success",
               Event.actor_user == user, Event.time >= since, Event.time < until),
        execution_options=opt,
    ) or 0  # fmt: skip
    last_group = session.execute(
        select(Event.type)
        .where(Event.type.in_(("group_member_added", "group_member_removed")),
               Event.target_user == user, Event.target_group.in_(ADMIN_GROUPS),
               Event.time < until)
        .order_by(Event.time.desc()).limit(1),
        execution_options=opt,
    ).scalar()  # fmt: skip
    in_group = last_group == "group_member_added"
    names = protected if protected is not None else protected_accounts(session, tenant_id)
    return UserContext(
        user=user,
        protected=user in names,
        admin=in_group or sudo > 0 or user == "root",
        sudo_commands_30d=int(sudo),
        usual_src_ips=tuple(ip for ip, _ in ips.most_common(5)),
        usual_countries=tuple(c for c, _ in countries.most_common(5)),
        logins_30d=len(logins),
    )


# --- changes (audited) -----------------------------------------------------------------------
def set_server_context(
    session: Session,
    tenant_id: uuid.UUID,
    server_id: uuid.UUID,
    changes: dict[str, Any],
    *,
    actor: Actor,
) -> ServerContext:
    """Validate and store server context. `changes` holds any of role, criticality,
    maintenance_windows (list of specs), admin_networks (list of CIDRs)."""
    unknown = set(changes) - {"role", "criticality", "maintenance_windows", "admin_networks"}
    if unknown:
        raise ValueError(f"unknown server context fields: {sorted(unknown)}")
    server = session.scalars(
        select(Server).where(Server.id == server_id), execution_options={TENANT_OPTION: tenant_id}
    ).one_or_none()
    if server is None:
        raise LookupError("server not found")
    before = ServerContext.of(server)
    merged = {**before.as_dict(), **changes}
    ctx = ServerContext.model_validate(
        {**merged, "maintenance_windows": [{"spec": s} for s in merged["maintenance_windows"]]}
    )
    new = ctx.as_dict()
    server.role = ctx.role
    server.criticality = ctx.criticality
    server.maintenance_windows = new["maintenance_windows"]
    server.admin_networks = new["admin_networks"]
    old = before.as_dict()
    diff = {k: {"old": old[k], "new": new[k]} for k in new if old[k] != new[k]}
    if diff:
        record(
            session,
            tenant_id,
            actor=actor,
            event_type=EventType.SERVER_CONTEXT_CHANGED,
            target=f"server:{server.id}",
            payload={"changes": diff},
        )
    return ctx


def set_protected_accounts(
    session: Session,
    tenant_id: uuid.UUID,
    *,
    add: Sequence[str] = (),
    remove: Sequence[str] = (),
    actor: Actor,
) -> tuple[str, ...]:
    """Edit the tenant's extra protected accounts. root and bastion are always protected."""
    for name in (*add, *remove):
        if not _ACCOUNT.match(name):
            raise ValueError(f"not a valid account name: {name!r}")
    if set(remove) & set(DEFAULT_PROTECTED):
        raise ValueError(f"{', '.join(DEFAULT_PROTECTED)} are always protected")
    repo = SettingRepository(session, tenant_id)
    stored = repo.get_value(PROTECTED_SETTING, None)
    old = [str(u) for u in stored] if isinstance(stored, list) else []
    new = sorted((set(old) | set(add)) - set(remove) - set(DEFAULT_PROTECTED))
    if new != sorted(old):
        repo.set_value(PROTECTED_SETTING, new)
        record(
            session,
            tenant_id,
            actor=actor,
            event_type=EventType.SETTINGS_CHANGED,
            target=f"tenant:{tenant_id}",
            payload={"key": PROTECTED_SETTING, "old": sorted(old), "new": new},
        )
    return protected_accounts(session, tenant_id)
