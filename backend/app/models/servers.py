"""Monitored servers, enrollment tokens and the internal CA."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import Enum, ForeignKey, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, IdMixin, TenantScoped, TimestampMixin


class PkiAuthority(IdMixin, TimestampMixin, Base):
    """The install-wide internal CA. Not tenant-scoped: it signs for every tenant.

    The private key is stored only encrypted (app.core.secretbox).
    """

    __tablename__ = "pki_authorities"

    name: Mapped[str] = mapped_column(String(64), unique=True)
    cert_pem: Mapped[str] = mapped_column(Text)
    key_encrypted: Mapped[str] = mapped_column(Text)
    fingerprint_sha256: Mapped[str] = mapped_column(String(64))
    not_after: Mapped[datetime]


class ServerStatus(enum.StrEnum):
    PENDING = "pending"  # created, waiting for enrollment
    ACTIVE = "active"  # has a valid certificate
    SILENT = "silent"  # active but stopped sending logs (set in WP-07)
    REVOKED = "revoked"  # certificate no longer accepted


class Server(IdMixin, TimestampMixin, TenantScoped, Base):
    """A customer Linux server that forwards its logs to Bastion.

    `hostname` and `os_release` are reported by the server itself at enrollment
    and are untrusted display data. Identity is the certificate serial.
    """

    __tablename__ = "servers"
    __table_args__ = (UniqueConstraint("tenant_id", "name"),)

    name: Mapped[str] = mapped_column(String(100))
    status: Mapped[ServerStatus] = mapped_column(
        Enum(ServerStatus, name="server_status", values_callable=lambda e: [m.value for m in e]),
        default=ServerStatus.PENDING,
    )
    reported_hostname: Mapped[str | None] = mapped_column(String(255))
    reported_os: Mapped[str | None] = mapped_column(String(255))
    cert_serial: Mapped[str | None] = mapped_column(String(64), unique=True)
    cert_fingerprint_sha256: Mapped[str | None] = mapped_column(String(64))
    cert_not_after: Mapped[datetime | None]
    enrolled_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    last_seen_at: Mapped[datetime | None]
    silence_threshold_s: Mapped[int] = mapped_column(Integer, default=900)
    # Context set by the admin (WP-15); validated by app.enrich.context.ServerContext.
    role: Mapped[str | None] = mapped_column(String(32))
    criticality: Mapped[str] = mapped_column(
        String(16), default="normal", server_default=text("'normal'")
    )
    maintenance_windows: Mapped[list[str]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb")
    )
    admin_networks: Mapped[list[str]] = mapped_column(
        JSONB, default=list, server_default=text("'[]'::jsonb")
    )
    # Response actions (WP-19): where the executor connects, and the pinned host key
    # (reported at enrollment or set by the admin; validated by app.respond.ssh).
    ssh_host: Mapped[str | None] = mapped_column(String(255))
    ssh_port: Mapped[int] = mapped_column(Integer, default=22, server_default=text("22"))
    ssh_host_key: Mapped[str | None] = mapped_column(Text)


class EnrollmentToken(IdMixin, TenantScoped, Base):
    """A single-use, short-lived token for enrolling one server.

    Only the SHA-256 of the token is stored.
    """

    __tablename__ = "enrollment_tokens"

    server_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("servers.id", ondelete="CASCADE"), index=True
    )
    token_sha256: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime]
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]
