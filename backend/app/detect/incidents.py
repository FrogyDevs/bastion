"""Alerts to incidents (WP-13).

Related alerts become one incident, so an admin sees one story:
"brute force -> login -> new sudoer -> new cron job", not four alerts.

Grouping is deterministic code:
- Every alert gets link keys from its entities: `ip:<src ip>` (tenant-wide),
  `user:<server>:<user>` (the same account on the same server) and
  `server:<server>` (for the shorter server window only).
- An ungrouped alert joins the open incident that shares a key within the
  key's window and whose first alert is within `max_span_hours`. If several
  match, the oldest incident wins. Incidents are never merged.
- Otherwise it opens a new incident.

Severity is the highest alert severity, raised one level when the incident
spans both an entry stage (credential access, initial access) and a
post-compromise stage (persistence, privilege escalation, defense evasion,
execution), and one more level when it spans four or more stages.

Only open incidents (new, investigating) take new alerts. Runs are idempotent:
alerts already in an incident are not regrouped. An incident is rewritten
(and audited) only when its alerts actually changed it.
"""

from __future__ import annotations

import logging
import uuid
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.repositories import SettingRepository
from app.core.tenancy import TENANT_OPTION
from app.detect.base import Severity, display
from app.enrich.summary import merge
from app.models import OPEN_STATUSES, Alert, AlertStatus, Incident, IncidentStatus, Tenant

log = logging.getLogger(__name__)

INCIDENTS_SETTING = "incidents"
SYSTEM_ACTOR = Actor.system("incidents")

# Attack stage of each rule's finding (MITRE ATT&CK tactics).
STAGES: dict[str, str] = {
    "R00": "defense_evasion",
    "R01": "credential_access",
    "R02": "initial_access",
    "R03": "initial_access",
    "R04": "initial_access",
    "R05": "persistence",
    "R06": "privilege_escalation",
    "R07": "persistence",
    "R08": "privilege_escalation",
    "R09": "persistence",
    "R10": "defense_evasion",
    "R11": "execution",
    "R12": "execution",
}
ENTRY = frozenset({"credential_access", "initial_access"})
POST_COMPROMISE = frozenset({"persistence", "privilege_escalation", "defense_evasion", "execution"})
LABELS = {
    "credential_access": "credential access",
    "initial_access": "login",
    "privilege_escalation": "privilege escalation",
    "persistence": "persistence",
    "defense_evasion": "defense evasion",
    "execution": "execution",
    "other": "other",
}

# Who acted. Not "users" (R01's list of accounts *tried*) or "run_as" (mostly root).
USER_FIELDS = ("user", "by_user")
IP_FIELDS = ("src_ip",)


class GroupingConfig(BaseModel):
    """Per-tenant tunables, stored in the setting `incidents`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    window_hours: int = Field(default=24, ge=1, le=168, description="ip/user link window")
    server_window_minutes: int = Field(
        default=120, ge=0, le=1440, description="same-server link window; 0 disables it"
    )
    max_span_hours: int = Field(default=72, ge=1, le=720)


def load_config(session: Session, tenant_id: uuid.UUID) -> GroupingConfig:
    stored = SettingRepository(session, tenant_id).get_value(INCIDENTS_SETTING, {})
    try:
        return GroupingConfig.model_validate(stored if isinstance(stored, Mapping) else {})
    except ValidationError:
        log.warning(
            "invalid incidents setting, using defaults", extra={"tenant_id": str(tenant_id)}
        )
        return GroupingConfig()


# --- pure grouping ---------------------------------------------------------------------------
@dataclass(frozen=True)
class AlertRef:
    id: int
    rule_id: str
    severity: Severity
    title: str
    first_seen: datetime
    last_seen: datetime
    server_id: uuid.UUID | None
    entities: Mapping[str, Any]
    enrichment: Mapping[str, Any] = field(default_factory=dict)

    @property
    def stage(self) -> str:
        return STAGES.get(self.rule_id, "other")

    def servers(self) -> list[str]:
        found = [str(s) for s in self.entities.get("servers") or [] if s]
        if self.server_id is not None:
            found.append(str(self.server_id))
        return sorted(set(found))

    def users(self) -> list[str]:
        return sorted({str(v) for f in USER_FIELDS if (v := self.entities.get(f))})

    def ips(self) -> list[str]:
        return sorted({str(v) for f in IP_FIELDS if (v := self.entities.get(f))})

    def link_keys(self) -> set[str]:
        out = {f"ip:{ip}" for ip in self.ips()}
        out |= {f"user:{s}:{u}" for s in self.servers() for u in self.users()}
        out |= {f"server:{s}" for s in self.servers()}
        return out


@dataclass
class Group:
    alerts: list[AlertRef]
    incident_id: uuid.UUID | None = None
    created_at: datetime | None = None  # orders existing incidents deterministically
    last_by_key: dict[str, datetime] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for a in self.alerts:
            self._track(a)

    def _track(self, a: AlertRef) -> None:
        for k in a.link_keys():
            prev = self.last_by_key.get(k)
            self.last_by_key[k] = a.last_seen if prev is None else max(prev, a.last_seen)

    def add(self, a: AlertRef) -> None:
        self.alerts.append(a)
        self._track(a)

    @property
    def first_seen(self) -> datetime:
        return min(a.first_seen for a in self.alerts)

    def links(self, a: AlertRef, cfg: GroupingConfig) -> bool:
        if a.first_seen - self.first_seen > timedelta(hours=cfg.max_span_hours):
            return False
        for k in a.link_keys():
            last = self.last_by_key.get(k)
            if last is None:
                continue
            if k.startswith("server:"):
                window = timedelta(minutes=cfg.server_window_minutes)
                if not cfg.server_window_minutes:
                    continue
            else:
                window = timedelta(hours=cfg.window_hours)
            # Alerts may arrive out of order; compare both directions.
            if a.first_seen - window <= last and self.first_seen - window <= a.last_seen:
                return True
        return False


def assign(groups: list[Group], alerts: Iterable[AlertRef], cfg: GroupingConfig) -> list[Group]:
    """Add each alert (oldest first) to the oldest linking group, or a new one."""
    for a in sorted(alerts, key=lambda a: (a.first_seen, a.id)):
        candidates = [g for g in groups if g.links(a, cfg)]
        if candidates:
            min(candidates, key=lambda g: (g.first_seen, min(x.id for x in g.alerts))).add(a)
        else:
            groups.append(Group([a]))
    return groups


@dataclass(frozen=True)
class Summary:
    title: str
    severity: Severity
    base_severity: Severity
    stages: list[str]
    entities: dict[str, Any]
    first_seen: datetime
    last_seen: datetime
    alert_count: int
    enrichment: dict[str, Any] = field(default_factory=dict)


def escalation(stages: Sequence[str]) -> int:
    present = set(stages)
    levels = 1 if present & ENTRY and present & POST_COMPROMISE else 0
    return levels + (1 if len(present - {"other"}) >= 4 else 0)


def summarize(alerts: Sequence[AlertRef]) -> Summary:
    ordered = sorted(alerts, key=lambda a: (a.first_seen, a.id))
    stages = list(dict.fromkeys(a.stage for a in ordered))
    base = max((a.severity for a in ordered), key=lambda s: s.rank)
    levels = list(Severity)
    severity = levels[min(base.rank + escalation(stages), len(levels) - 1)]
    users = Counter(u for a in ordered for u in a.users())
    entities = {
        "users": sorted(users),
        "src_ips": sorted({ip for a in ordered for ip in a.ips()}),
        "servers": sorted({s for a in ordered for s in a.servers()}),
        "rules": sorted({a.rule_id for a in ordered}),
    }
    if escalation(stages):
        # Subject: the account most alerts are about, else the address, else the server.
        subject = (
            min(users, key=lambda u: (-users[u], u))
            if users
            else (entities["src_ips"] or entities["servers"] or ["unknown"])[0]
        )
        chain = " → ".join(LABELS.get(s, s) for s in stages)
        title = f"Possible compromise of {display(subject, 40)}: {chain}"
    else:
        top = min(ordered, key=lambda a: (-a.severity.rank, a.first_seen, a.id))
        more = len(ordered) - 1
        title = top.title + (f" (+{more} related)" if more else "")
    return Summary(
        title=title[:500],
        severity=severity,
        base_severity=base,
        stages=stages,
        entities=entities,
        first_seen=ordered[0].first_seen,
        last_seen=max(a.last_seen for a in ordered),
        alert_count=len(ordered),
        enrichment=merge(a.enrichment for a in ordered),
    )


# --- database --------------------------------------------------------------------------------
def to_ref(a: Alert) -> AlertRef:
    return AlertRef(
        a.id,
        a.rule_id,
        a.severity,
        a.title,
        a.first_seen,
        a.last_seen,
        a.server_id,
        a.entities,
        a.enrichment or {},
    )


@dataclass
class GroupStats:
    created: int = 0
    updated: int = 0
    grouped_alerts: int = 0


def _apply(incident: Incident, s: Summary) -> bool:
    """Copy the summary onto the incident; True if anything changed."""
    values = {
        "title": s.title,
        "severity": s.severity,
        "base_severity": s.base_severity,
        "stages": s.stages,
        "entities": s.entities,
        "first_seen": s.first_seen,
        "last_seen": s.last_seen,
        "alert_count": s.alert_count,
        "enrichment": s.enrichment,
    }
    changed = False
    for name, value in values.items():
        if getattr(incident, name) != value:
            setattr(incident, name, value)
            changed = True
    return changed


def group_tenant(session: Session, tenant_id: uuid.UUID, now: datetime) -> GroupStats:
    cfg = load_config(session, tenant_id)
    opt = {TENANT_OPTION: tenant_id}
    stats = GroupStats()
    open_incidents = session.scalars(
        select(Incident)
        .where(Incident.status.in_(OPEN_STATUSES))
        .order_by(Incident.first_seen, Incident.id),
        execution_options=opt,
    ).all()
    members: dict[uuid.UUID, list[Alert]] = {i.id: [] for i in open_incidents}
    if members:
        for a in session.scalars(
            select(Alert).where(Alert.incident_id.in_(members)).order_by(Alert.id),
            execution_options=opt,
        ):
            members[a.incident_id].append(a)  # type: ignore[index]
    by_id = {i.id: i for i in open_incidents}
    groups = [
        Group([to_ref(a) for a in members[i.id]], incident_id=i.id, created_at=i.created_at)
        for i in open_incidents
        if members[i.id]
    ]
    pending = session.scalars(
        select(Alert).where(Alert.incident_id.is_(None)).order_by(Alert.first_seen, Alert.id),
        execution_options=opt,
    ).all()
    alerts_by_id = {a.id: a for a in pending}
    known = {a.id for g in groups for a in g.alerts}
    assign(groups, [to_ref(a) for a in pending], cfg)

    for g in groups:
        summary = summarize(g.alerts)
        new_ids = [a.id for a in g.alerts if a.id not in known]
        if g.incident_id is None:
            incident = Incident(tenant_id=tenant_id, status=IncidentStatus.NEW)
            _apply(incident, summary)
            session.add(incident)
            session.flush()
            g.incident_id = incident.id
            stats.created += 1
            record(
                session,
                tenant_id,
                actor=SYSTEM_ACTOR,
                event_type=EventType.INCIDENT_CREATED,
                target=f"incident:{incident.id}",
                payload={
                    "alert_ids": new_ids,
                    "severity": summary.severity.value,
                    "stages": summary.stages,
                },
            )
        else:
            incident = by_id[g.incident_id]
            before = incident.severity
            if not _apply(incident, summary) and not new_ids:
                continue
            stats.updated += 1
            incident.triaged_at = None  # changed: triage again
            if new_ids:
                record(
                    session,
                    tenant_id,
                    actor=SYSTEM_ACTOR,
                    event_type=EventType.INCIDENT_ALERT_ADDED,
                    target=f"incident:{incident.id}",
                    payload={"alert_ids": new_ids},
                )
            if summary.severity.rank > before.rank:
                record(
                    session,
                    tenant_id,
                    actor=SYSTEM_ACTOR,
                    event_type=EventType.INCIDENT_ESCALATED,
                    target=f"incident:{incident.id}",
                    payload={
                        "from": before.value,
                        "to": summary.severity.value,
                        "stages": summary.stages,
                    },
                )
        for alert_id in new_ids:
            alerts_by_id[alert_id].incident_id = g.incident_id
        stats.grouped_alerts += len(new_ids)
    session.flush()
    return stats


def group_alerts(session: Session, now: datetime) -> GroupStats:
    """Group every tenant's new alerts. Caller commits."""
    total = GroupStats()
    for tenant in session.scalars(select(Tenant).order_by(Tenant.slug)).all():
        with session.begin_nested():
            s = group_tenant(session, tenant.id, now)
        total.created += s.created
        total.updated += s.updated
        total.grouped_alerts += s.grouped_alerts
    return total


# --- lifecycle -------------------------------------------------------------------------------
TRANSITIONS: dict[IncidentStatus, frozenset[IncidentStatus]] = {
    IncidentStatus.NEW: frozenset(
        {IncidentStatus.INVESTIGATING, IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE}
    ),
    IncidentStatus.INVESTIGATING: frozenset(
        {IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE}
    ),
    IncidentStatus.RESOLVED: frozenset({IncidentStatus.INVESTIGATING}),  # reopen
    IncidentStatus.FALSE_POSITIVE: frozenset({IncidentStatus.INVESTIGATING}),  # reopen
}
MAX_NOTE = 2000


class InvalidTransitionError(ValueError):
    pass


class IncidentNotFoundError(LookupError):
    pass


def change_status(
    session: Session,
    tenant_id: uuid.UUID,
    incident_id: uuid.UUID,
    to: IncidentStatus,
    *,
    actor: Actor,
    note: str = "",
) -> Incident:
    """Move an incident along its lifecycle. Closing it closes its alerts; reopening reopens."""
    opt = {TENANT_OPTION: tenant_id}
    incident = session.scalars(
        select(Incident).where(Incident.id == incident_id).with_for_update(), execution_options=opt
    ).one_or_none()
    if incident is None:
        raise IncidentNotFoundError(str(incident_id))
    current = incident.status
    if to not in TRANSITIONS[current]:
        raise InvalidTransitionError(f"{current.value} -> {to.value} is not allowed")
    incident.status = to
    alert_status = AlertStatus.OPEN if to in OPEN_STATUSES else AlertStatus.CLOSED
    for a in session.scalars(
        select(Alert).where(Alert.incident_id == incident.id), execution_options=opt
    ):
        a.status = alert_status
    record(
        session,
        tenant_id,
        actor=actor,
        event_type=EventType.INCIDENT_STATUS_CHANGED,
        target=f"incident:{incident.id}",
        payload={"from": current.value, "to": to.value, "note": note[:MAX_NOTE]},
    )
    session.flush()
    return incident


def recent_incidents(session: Session, tenant_id: uuid.UUID, limit: int = 50) -> list[Incident]:
    return list(
        session.scalars(
            select(Incident).order_by(Incident.last_seen.desc(), Incident.id).limit(limit),
            execution_options={TENANT_OPTION: tenant_id},
        )
    )


def incident_with_alerts(
    session: Session, tenant_id: uuid.UUID, incident_id: uuid.UUID
) -> tuple[Incident, list[Alert]]:
    opt = {TENANT_OPTION: tenant_id}
    incident = session.scalars(
        select(Incident).where(Incident.id == incident_id), execution_options=opt
    ).one_or_none()
    if incident is None:
        raise IncidentNotFoundError(str(incident_id))
    alerts = session.scalars(
        select(Alert).where(Alert.incident_id == incident.id).order_by(Alert.first_seen, Alert.id),
        execution_options=opt,
    ).all()
    return incident, list(alerts)
