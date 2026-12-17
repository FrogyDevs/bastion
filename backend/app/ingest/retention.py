"""Retention: delete raw and normalized events past each tenant's retention period (WP-08).

The period is the tenant setting `retention_days` (1-3650), falling back to
`RETENTION_DAYS_DEFAULT` (90). Age is measured on `received_at`, which comes
from Bastion's own clock: a forged timestamp in a log line can't keep data
forever or get it deleted early. Every run writes a `retention.run` audit entry
per tenant with the counts.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.repositories import SettingRepository
from app.core.tenancy import TENANT_OPTION
from app.models import Event, RawEvent, Tenant

log = logging.getLogger("app.retention")

SETTING_KEY = "retention_days"
MIN_DAYS = 1
MAX_DAYS = 3650
CHUNK = 5000
ACTOR = Actor.system("retention")


def valid_days(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if MIN_DAYS <= value <= MAX_DAYS else None


def retention_days(session: Session, tenant_id: uuid.UUID, default: int) -> int:
    value = SettingRepository(session, tenant_id).get_value(SETTING_KEY)
    if value is None:
        return default
    days = valid_days(value)
    if days is None:
        log.warning("invalid retention setting, using default", extra={"tenant_id": str(tenant_id)})
        return default
    return days


def set_retention_days(session: Session, tenant_id: uuid.UUID, days: int, *, default: int,
                       actor: Actor) -> int:  # fmt: skip
    """Change how long events are kept (audited). Returns the new value."""
    if valid_days(days) is None:
        raise ValueError(f"retention must be between {MIN_DAYS} and {MAX_DAYS} days")
    repo = SettingRepository(session, tenant_id)
    current = retention_days(session, tenant_id, default)
    if days != current or repo.get_value(SETTING_KEY) is None:
        repo.set_value(SETTING_KEY, days)
        record(session, tenant_id, actor=actor, event_type=EventType.SETTINGS_CHANGED,
               target=f"tenant:{tenant_id}",
               payload={"key": SETTING_KEY, "old": current, "new": days})  # fmt: skip
    return days


def _delete_older(
    session: Session, model: type[RawEvent] | type[Event], tenant_id: uuid.UUID, cutoff: datetime
) -> int:
    scope = {TENANT_OPTION: tenant_id}
    total = 0
    while True:
        ids = list(
            session.scalars(
                select(model.id)
                .where(model.tenant_id == tenant_id, model.received_at < cutoff)
                .limit(CHUNK),
                execution_options=scope,
            )
        )
        if not ids:
            return total
        session.execute(
            delete(model)
            .where(model.tenant_id == tenant_id, model.id.in_(ids))
            .execution_options(synchronize_session=False),
            execution_options=scope,
        )
        total += len(ids)


@dataclass(frozen=True)
class RetentionResult:
    tenant_id: uuid.UUID
    days: int
    cutoff: datetime
    events: int
    raw_events: int


def run_retention(session: Session, now: datetime, default_days: int) -> list[RetentionResult]:
    """Apply retention for every tenant. Caller commits."""
    results = []
    for tenant in session.scalars(select(Tenant).order_by(Tenant.slug)):
        days = retention_days(session, tenant.id, default_days)
        cutoff = now - timedelta(days=days)
        events = _delete_older(session, Event, tenant.id, cutoff)
        raw = _delete_older(session, RawEvent, tenant.id, cutoff)
        record(
            session,
            tenant.id,
            actor=ACTOR,
            event_type=EventType.RETENTION_RUN,
            target=f"tenant:{tenant.id}",
            payload={
                "retention_days": days,
                "cutoff": cutoff.isoformat(),
                "deleted_events": events,
                "deleted_raw_events": raw,
            },
        )
        results.append(RetentionResult(tenant.id, days, cutoff, events, raw))
    session.flush()
    return results
