"""Raw log events as received from servers (WP-07)."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    Enum,
    ForeignKey,
    Identity,
    Index,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TenantScoped


class ParseStatus(enum.StrEnum):
    PARSED = "parsed"
    UNKNOWN = "unknown"  # no parser for the program, or a line the parser doesn't know
    ERROR = "error"  # the parser failed on this line


class RawEvent(TenantScoped, Base):
    """One accepted syslog message.

    Tenant and server come from the sender's certificate. Everything else
    (hostname, program, message, fields) is untrusted content from the server.
    `message` and string `fields` are redacted before storage.
    """

    __tablename__ = "raw_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "server_id", "dedup_key"),
        Index("ix_raw_events_tenant_received", "tenant_id", "received_at"),
        Index("ix_raw_events_server_received", "tenant_id", "server_id", "received_at"),
        Index(
            "ix_raw_events_not_parsed",
            "tenant_id",
            "program",
            postgresql_where=text("parse_status <> 'parsed'"),
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    server_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("servers.id", ondelete="RESTRICT"))
    received_at: Mapped[datetime]
    event_time: Mapped[datetime | None]
    facility: Mapped[int] = mapped_column(SmallInteger)
    severity: Mapped[int] = mapped_column(SmallInteger)
    syslog_format: Mapped[str] = mapped_column(String(16))
    reported_hostname: Mapped[str | None] = mapped_column(String(255))
    program: Mapped[str | None] = mapped_column(String(48))
    procid: Mapped[str | None] = mapped_column(String(128))
    message: Mapped[str] = mapped_column(Text)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    parse_status: Mapped[ParseStatus] = mapped_column(
        Enum(ParseStatus, name="parse_status", values_callable=lambda e: [m.value for m in e])
    )
    parser: Mapped[str | None] = mapped_column(String(32))
    action: Mapped[str | None] = mapped_column(String(64))
    fields: Mapped[dict[str, Any]] = mapped_column(server_default=text("'{}'::jsonb"))
    dedup_key: Mapped[str] = mapped_column(String(64))
