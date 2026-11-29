"""Core tables: tenants, admin users and per-tenant settings."""

from __future__ import annotations

import enum
from typing import Any

from sqlalchemy import Enum, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, IdMixin, TenantScoped, TimestampMixin


class Tenant(IdMixin, TimestampMixin, Base):
    """A customer organization. Not tenant-scoped itself: it *is* the scope."""

    __tablename__ = "tenants"

    name: Mapped[str] = mapped_column(String(200))
    slug: Mapped[str] = mapped_column(String(64), unique=True)
    is_active: Mapped[bool] = mapped_column(default=True, server_default="true")


class UserRole(enum.StrEnum):
    ADMIN = "admin"
    VIEWER = "viewer"


class User(IdMixin, TimestampMixin, TenantScoped, Base):
    """An account that can log in to the KMU-SOC UI for one tenant.

    Password hashing and TOTP arrive with authentication in WP-21.
    """

    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("tenant_id", "email"),)

    email: Mapped[str] = mapped_column(String(320))
    display_name: Mapped[str | None] = mapped_column(String(200))
    role: Mapped[UserRole] = mapped_column(
        Enum(UserRole, name="user_role", values_callable=lambda e: [m.value for m in e]),
        default=UserRole.VIEWER,
    )
    password_hash: Mapped[str | None] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(default=True, server_default="true")


class Setting(IdMixin, TimestampMixin, TenantScoped, Base):
    """A per-tenant key/value setting (JSON value)."""

    __tablename__ = "settings"
    __table_args__ = (UniqueConstraint("tenant_id", "key"),)

    key: Mapped[str] = mapped_column(String(100))
    value: Mapped[Any] = mapped_column(JSONB)
