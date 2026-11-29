"""Repositories for the core tables."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.tenancy import TenantRepository
from app.models import Setting, Tenant, User


class UserRepository(TenantRepository[User]):
    model = User

    def get_by_email(self, email: str) -> User | None:
        found = self.list(User.email == email.lower(), limit=1)
        return found[0] if found else None

    def create(self, email: str, **fields: Any) -> User:
        return self.add(User(email=email.lower(), **fields))


class SettingRepository(TenantRepository[Setting]):
    model = Setting

    def get_value(self, key: str, default: Any = None) -> Any:
        found = self.list(Setting.key == key, limit=1)
        return found[0].value if found else default

    def set_value(self, key: str, value: Any) -> Setting:
        found = self.list(Setting.key == key, limit=1)
        if found:
            found[0].value = value
            self.session.flush()
            return found[0]
        return self.add(Setting(key=key, value=value))


class TenantStore:
    """Access to the `tenants` table itself (not tenant-scoped: it is the scope)."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def create(self, name: str, slug: str) -> Tenant:
        tenant = Tenant(name=name, slug=slug)
        self.session.add(tenant)
        self.session.flush()
        return tenant

    def get(self, tenant_id: uuid.UUID) -> Tenant | None:
        return self.session.get(Tenant, tenant_id)

    def get_by_slug(self, slug: str) -> Tenant | None:
        return self.session.scalars(select(Tenant).where(Tenant.slug == slug)).one_or_none()
