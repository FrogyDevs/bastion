"""Raw log events as received from servers (WP-07)."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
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
from sqlalchemy.dialects.postgresql import ARRAY, INET
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TenantScoped

IPAddress = IPv4Address | IPv6Address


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
        Index("ix_raw_events_pending", "id", postgresql_where=text("NOT normalized")),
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
    # False until the normalizer (WP-08) has turned this row into events or skipped it.
    normalized: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))


class Event(TenantScoped, Base):
    """A normalized security event: the one schema every detection rule reads (WP-08).

    Built from one raw event, or from several for multi-line records (auditd).
    Like raw events, every value except tenant/server identity is untrusted.
    """

    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "event_key"),
        Index("ix_events_tenant_time", "tenant_id", "time"),
        Index("ix_events_tenant_type_time", "tenant_id", "type", "time"),
        Index("ix_events_tenant_type_received", "tenant_id", "type", "received_at"),
        Index("ix_events_tenant_src_ip", "tenant_id", "src_ip"),
        Index("ix_events_tenant_actor_user", "tenant_id", "actor_user"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    server_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("servers.id", ondelete="RESTRICT"))
    event_key: Mapped[str] = mapped_column(String(64))
    schema_version: Mapped[int] = mapped_column(SmallInteger)
    time: Mapped[datetime]
    received_at: Mapped[datetime]
    source: Mapped[str] = mapped_column(String(32))
    category: Mapped[str] = mapped_column(String(32))
    type: Mapped[str] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(16))
    actor_user: Mapped[str | None] = mapped_column(String(64))
    actor_uid: Mapped[int | None] = mapped_column(BigInteger)
    actor_process: Mapped[str | None] = mapped_column(String(256))
    src_ip: Mapped[IPAddress | None] = mapped_column(INET)
    src_port: Mapped[int | None] = mapped_column(Integer)
    target_user: Mapped[str | None] = mapped_column(String(64))
    target_uid: Mapped[int | None] = mapped_column(BigInteger)
    target_group: Mapped[str | None] = mapped_column(String(64))
    target_file: Mapped[str | None] = mapped_column(String(1024))
    target_unit: Mapped[str | None] = mapped_column(String(256))
    target_package: Mapped[str | None] = mapped_column(String(256))
    dst_ip: Mapped[IPAddress | None] = mapped_column(INET)
    dst_port: Mapped[int | None] = mapped_column(Integer)
    command: Mapped[str | None] = mapped_column(Text)
    # Filled by offline enrichment (WP-15); null until then.
    src_country: Mapped[str | None] = mapped_column(String(2))
    src_asn: Mapped[int | None] = mapped_column(BigInteger)
    details: Mapped[dict[str, Any]] = mapped_column(server_default=text("'{}'::jsonb"))
    raw_refs: Mapped[list[int]] = mapped_column(ARRAY(BigInteger))
