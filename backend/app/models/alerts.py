"""Alerts raised by detection rules (WP-09)."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Enum,
    ForeignKey,
    Identity,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from app.detect.base import Severity
from app.models.base import Base, TenantScoped, TimestampMixin


class AlertStatus(enum.StrEnum):
    OPEN = "open"
    CLOSED = "closed"


def _values(e: type[enum.Enum]) -> list[str]:
    return [m.value for m in e]


class Alert(TimestampMixin, TenantScoped, Base):
    """One finding of one rule. The same finding seen again updates this row."""

    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint("tenant_id", "rule_id", "dedup_key"),
        Index("ix_alerts_tenant_created", "tenant_id", "created_at"),
        Index("ix_alerts_tenant_status", "tenant_id", "status"),
        Index(
            "ix_alerts_ungrouped",
            "tenant_id",
            "first_seen",
            postgresql_where=text("incident_id IS NULL"),
        ),
        Index("ix_alerts_unenriched", "tenant_id", postgresql_where=text("enriched_at IS NULL")),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(16))
    rule_version: Mapped[int] = mapped_column(SmallInteger)
    dedup_key: Mapped[str] = mapped_column(String(256))
    severity: Mapped[Severity] = mapped_column(
        Enum(Severity, name="alert_severity", values_callable=_values)
    )
    status: Mapped[AlertStatus] = mapped_column(
        Enum(AlertStatus, name="alert_status", values_callable=_values),
        default=AlertStatus.OPEN,
        server_default=text("'open'"),
    )
    title: Mapped[str] = mapped_column(Text)
    server_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("servers.id", ondelete="RESTRICT")
    )
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    event_count: Mapped[int] = mapped_column(Integer)
    entities: Mapped[dict[str, Any]]
    evidence_event_ids: Mapped[list[int]] = mapped_column(ARRAY(BigInteger))
    # Offline enrichment (WP-15): ips, users, servers. Set once, before grouping.
    enrichment: Mapped[dict[str, Any]] = mapped_column(
        default=dict, server_default=text("'{}'::jsonb")
    )
    enriched_at: Mapped[datetime | None]
    # Set by incident grouping (WP-13); NULL until grouped.
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="RESTRICT"), index=True
    )
