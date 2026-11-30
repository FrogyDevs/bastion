"""Incidents: related alerts grouped into one story (WP-13)."""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Any

from sqlalchemy import Enum, Index, Integer, Text, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.detect.base import Severity
from app.models.base import Base, IdMixin, TenantScoped, TimestampMixin


class IncidentStatus(enum.StrEnum):
    NEW = "new"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


OPEN_STATUSES = (IncidentStatus.NEW, IncidentStatus.INVESTIGATING)


def _values(e: type[enum.Enum]) -> list[str]:
    return [m.value for m in e]


class Incident(IdMixin, TimestampMixin, TenantScoped, Base):
    """Alerts point here through `alerts.incident_id` (the alert refs)."""

    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_tenant_status", "tenant_id", "status"),
        Index("ix_incidents_tenant_last_seen", "tenant_id", "last_seen"),
        Index("ix_incidents_untriaged", "tenant_id", postgresql_where=text("triaged_at IS NULL")),
    )

    title: Mapped[str] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(
        Enum(Severity, name="alert_severity", values_callable=_values, create_type=False)
    )
    # Highest alert severity before escalation; kept so the escalation is explainable.
    base_severity: Mapped[Severity] = mapped_column(
        Enum(Severity, name="alert_severity", values_callable=_values, create_type=False)
    )
    status: Mapped[IncidentStatus] = mapped_column(
        Enum(IncidentStatus, name="incident_status", values_callable=_values),
        default=IncidentStatus.NEW,
        server_default=text("'new'"),
    )
    # {"users": [...], "src_ips": [...], "servers": [...], "rules": [...]}
    entities: Mapped[dict[str, Any]]
    stages: Mapped[list[str]] = mapped_column(JSONB)  # attack stages, first appearance order
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    alert_count: Mapped[int] = mapped_column(Integer)
    # Merged enrichment of its alerts (WP-15).
    enrichment: Mapped[dict[str, Any]] = mapped_column(
        default=dict, server_default=text("'{}'::jsonb")
    )
    # Latest TriageResult (WP-16) as JSON; NULL = needs (re-)triage.
    triage: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    triaged_at: Mapped[datetime | None]
    # Proposed response actions with their propose-phase policy decisions (WP-18).
    proposals: Mapped[list[dict[str, Any]] | None] = mapped_column(JSONB)
    # True/false-positive verdict from an analyst (WP-21): verdict, note, by, at.
    feedback: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
