"""Tenant user accounts (admins approve response actions, WP-20).

Passwords and login arrive with authentication (WP-21); until then accounts are
created and changed with the CLI. Every change is audited.
"""

from __future__ import annotations

import re
import uuid

from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.repositories import UserRepository
from app.models import User, UserRole

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")


class UserError(ValueError):
    pass


def _role(role: str) -> UserRole:
    try:
        return UserRole(role)
    except ValueError:
        raise UserError(f"role must be one of {', '.join(r.value for r in UserRole)}") from None


def add_user(session: Session, tenant_id: uuid.UUID, email: str, *, role: str, actor: Actor,
             display_name: str | None = None) -> User:  # fmt: skip
    email = email.strip().lower()
    if not EMAIL_RE.match(email):
        raise UserError("not a valid e-mail address")
    repo = UserRepository(session, tenant_id)
    if repo.get_by_email(email) is not None:
        raise UserError("a user with this e-mail already exists in the tenant")
    name = (display_name or "").strip()[:200] or None
    user = repo.create(email, role=_role(role), display_name=name, is_active=True)
    record(session, tenant_id, actor=actor, event_type=EventType.USER_CREATED,
           target=f"user:{user.id}", payload={"email": email, "role": user.role.value})  # fmt: skip
    return user


def update_user(session: Session, tenant_id: uuid.UUID, email: str, *, actor: Actor,
                role: str | None = None, active: bool | None = None) -> User:  # fmt: skip
    user = UserRepository(session, tenant_id).get_by_email(email.strip())
    if user is None:
        raise UserError("no such user in this tenant")
    old = {"role": user.role.value, "active": user.is_active}
    if role is not None:
        user.role = _role(role)
    if active is not None:
        user.is_active = active
    new = {"role": user.role.value, "active": user.is_active}
    if new != old:
        session.flush()
        record(session, tenant_id, actor=actor, event_type=EventType.USER_UPDATED,
               target=f"user:{user.id}", payload={"old": old, "new": new})  # fmt: skip
    return user


def get_user(session: Session, tenant_id: uuid.UUID, email: str) -> User:
    user = UserRepository(session, tenant_id).get_by_email(email.strip())
    if user is None:
        raise UserError("no such user in this tenant")
    return user


def list_users(session: Session, tenant_id: uuid.UUID) -> list[User]:
    return UserRepository(session, tenant_id).list(order_by=[User.email])
