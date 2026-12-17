"""Read-side queries for the API (WP-21): paginated, always scoped to one tenant."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.core.tenancy import TENANT_OPTION
from app.detect.base import Severity
from app.models import Alert, AuditEntry, Incident, IncidentStatus, Server

MAX_LIMIT = 200


@dataclass(frozen=True)
class Page[T]:
    items: list[T]
    total: int
    limit: int
    offset: int


def page(session: Session, stmt: Select[Any], tenant_id: uuid.UUID, *, limit: int,
         offset: int) -> Page[Any]:  # fmt: skip
    limit = max(1, min(limit, MAX_LIMIT))
    offset = max(0, offset)
    opt = {TENANT_OPTION: tenant_id}
    total = session.scalar(
        select(func.count()).select_from(stmt.order_by(None).subquery()), execution_options=opt
    )
    items = list(session.scalars(stmt.limit(limit).offset(offset), execution_options=opt))
    return Page(items, int(total or 0), limit, offset)


def _incident_order(sort: str) -> tuple[Any, ...]:
    # Postgres orders the enum by declaration: low < medium < high < critical.
    tail = (Incident.last_seen.desc(), Incident.id)
    match sort:
        case "first_seen":
            return (Incident.first_seen.desc(), Incident.id)
        case "severity":
            return (Incident.severity.desc(), *tail)
        case "alerts":
            return (Incident.alert_count.desc(), *tail)
        case _:
            return tail


def incidents(session: Session, tenant_id: uuid.UUID, *,
              statuses: Sequence[IncidentStatus] | None = None,
              severities: Sequence[Severity] | None = None, user: str | None = None,
              sort: str = "last_seen", limit: int = 50,
              offset: int = 0) -> Page[Incident]:  # fmt: skip
    stmt = select(Incident).where(Incident.tenant_id == tenant_id)
    if statuses:
        stmt = stmt.where(Incident.status.in_(list(statuses)))
    if severities:
        stmt = stmt.where(Incident.severity.in_(list(severities)))
    if user:
        stmt = stmt.where(Incident.entities["users"].contains([user]))
    stmt = stmt.order_by(*_incident_order(sort))
    return page(session, stmt, tenant_id, limit=limit, offset=offset)


def alerts(session: Session, tenant_id: uuid.UUID, *, incident_id: uuid.UUID | None = None,
           limit: int = 50, offset: int = 0) -> Page[Alert]:  # fmt: skip
    stmt = select(Alert).where(Alert.tenant_id == tenant_id)
    if incident_id is not None:
        stmt = stmt.where(Alert.incident_id == incident_id)
    stmt = stmt.order_by(Alert.last_seen.desc(), Alert.id.desc())
    return page(session, stmt, tenant_id, limit=limit, offset=offset)


def audit_entries(session: Session, tenant_id: uuid.UUID, *, event_prefix: str | None = None,
                  target: str | None = None, actor_id: str | None = None,
                  since: datetime | None = None, until: datetime | None = None,
                  limit: int = 50, offset: int = 0) -> Page[AuditEntry]:  # fmt: skip
    stmt = select(AuditEntry).where(AuditEntry.tenant_id == tenant_id)
    if event_prefix:
        stmt = stmt.where(AuditEntry.event_type.startswith(event_prefix, autoescape=True))
    if target:
        stmt = stmt.where(AuditEntry.target == target)
    if actor_id:
        stmt = stmt.where(AuditEntry.actor_id == actor_id)
    if since is not None:
        stmt = stmt.where(AuditEntry.timestamp >= since)
    if until is not None:
        stmt = stmt.where(AuditEntry.timestamp < until)
    stmt = stmt.order_by(AuditEntry.seq.desc())
    return page(session, stmt, tenant_id, limit=limit, offset=offset)


def servers(session: Session, tenant_id: uuid.UUID) -> list[Server]:
    return list(
        session.scalars(
            select(Server).where(Server.tenant_id == tenant_id).order_by(Server.name),
            execution_options={TENANT_OPTION: tenant_id},
        )
    )
