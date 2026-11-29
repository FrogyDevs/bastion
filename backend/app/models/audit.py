"""Append-only, hash-chained audit log."""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, Enum, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, IdMixin, TenantScoped


class ActorType(enum.StrEnum):
    USER = "user"
    SYSTEM = "system"


class AuditEntry(IdMixin, TenantScoped, Base):
    """One audit record. Rows are never updated or deleted (DB-enforced)."""

    __tablename__ = "audit_log"
    __table_args__ = (UniqueConstraint("tenant_id", "seq"),)

    seq: Mapped[int] = mapped_column(BigInteger)
    timestamp: Mapped[datetime]
    actor_type: Mapped[ActorType] = mapped_column(
        Enum(ActorType, name="audit_actor_type", values_callable=lambda e: [m.value for m in e])
    )
    actor_id: Mapped[str | None] = mapped_column(String(200))
    event_type: Mapped[str] = mapped_column(String(100))
    target: Mapped[str | None] = mapped_column(String(500))
    payload: Mapped[Any] = mapped_column(JSONB)
    previous_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)
