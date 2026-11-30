"""Login, sessions and credential changes (WP-21).

- Login needs tenant, e-mail, password and (by default) a TOTP code. Every
  failure gives the client the same answer; the audit log has the reason.
- `auth_max_failures` wrong attempts lock the account for `auth_lockout_minutes`;
  `auth_ip_max_failures` failures from one address in 15 minutes block that
  address for the rest of the window.
- Sessions live in the database. The browser holds a random token (cookie);
  only its SHA-256 is stored, as for the CSRF token. A session ends after
  `auth_session_idle_minutes` without use, after `auth_session_absolute_hours`,
  on logout, on a password change, or when the user is deactivated.
- Login results are returned (not raised) so the caller can commit failure
  counters and audit entries before answering.
"""

from __future__ import annotations

import enum
import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.auth.credentials import (
    hash_password,
    needs_rehash,
    new_totp_secret,
    provisioning_uri,
    verify_password,
    verify_totp,
)
from app.core.config import Settings
from app.core.secretbox import SecretBox, SecretBoxError
from app.core.tenancy import TENANT_OPTION, UNSCOPED_OPTION
from app.core.users import UserError, get_user
from app.models import LoginFailure, Tenant, User, UserSession

IP_WINDOW = timedelta(minutes=15)
TOUCH_EVERY = timedelta(seconds=60)
_TOTP_CONTEXT = "bastion:auth:totp:v1:{user_id}"


def csrf_for(token: str) -> str:
    """The CSRF token of a session: derived from the (HttpOnly) session token, so every tab
    can fetch the same one; knowing it reveals nothing about the session token."""
    return hashlib.sha256(b"bastion-csrf:" + token.encode()).hexdigest()


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _clip(value: str | None, n: int) -> str | None:
    if not value:
        return None
    return "".join(ch if ch.isprintable() else " " for ch in value)[:n]


class LoginOutcome(enum.StrEnum):
    OK = "ok"
    FAILED = "failed"  # wrong tenant/user/password/code, locked or inactive: one answer
    THROTTLED = "throttled"  # too many failures from this address


@dataclass(frozen=True)
class LoginResult:
    outcome: LoginOutcome
    session: UserSession | None = None
    user: User | None = None
    token: str | None = None  # only here, once: set it as the cookie
    csrf: str | None = None


@dataclass(frozen=True)
class Authenticated:
    session: UserSession
    user: User


# --- login -----------------------------------------------------------------------------------
def _ip_failures(session: Session, ip: str, now: datetime) -> int:
    n = session.scalar(
        select(func.count()).select_from(LoginFailure)
        .where(LoginFailure.ip == ip, LoginFailure.at > now - IP_WINDOW)
    )  # fmt: skip
    return int(n or 0)


def _fail(session: Session, ip: str, now: datetime, user: User | None, reason: str,
          settings: Settings) -> LoginResult:  # fmt: skip
    session.add(LoginFailure(ip=ip[:64], at=now))
    session.execute(delete(LoginFailure).where(LoginFailure.at < now - IP_WINDOW * 4))
    if user is not None:
        payload: dict[str, object] = {"reason": reason, "ip": ip}
        if reason in ("password", "totp"):
            user.failed_logins += 1
            payload["failures"] = user.failed_logins
            if user.failed_logins >= settings.auth_max_failures:
                user.locked_until = now + timedelta(minutes=settings.auth_lockout_minutes)
                user.failed_logins = 0
                record(session, user.tenant_id, actor=Actor.system("auth"),
                       event_type=EventType.AUTH_LOCKED, target=f"user:{user.id}",
                       payload={"until": user.locked_until.isoformat(), "ip": ip})  # fmt: skip
        record(session, user.tenant_id, actor=Actor.system("auth"),
               event_type=EventType.AUTH_LOGIN_FAILED, target=f"user:{user.id}",
               payload=payload)  # fmt: skip
    session.flush()
    return LoginResult(LoginOutcome.FAILED)


def login(session: Session, box: SecretBox, settings: Settings, *, tenant_slug: str, email: str,
          password: str, totp_code: str | None, ip: str, user_agent: str | None,
          now: datetime) -> LoginResult:  # fmt: skip
    if _ip_failures(session, ip, now) >= settings.auth_ip_max_failures:
        return LoginResult(LoginOutcome.THROTTLED)
    tenant = session.scalars(
        select(Tenant).where(Tenant.slug == tenant_slug.strip().lower(), Tenant.is_active)
    ).one_or_none()
    user: User | None = None
    if tenant is not None:
        try:
            user = get_user(session, tenant.id, email)
        except UserError:
            user = None
    password_ok = verify_password(user.password_hash if user else None, password)
    if user is None:
        # Unknown tenant or user: no account to count against, and the attempted
        # name is not stored (people type passwords into the wrong field).
        return _fail(session, ip, now, None, "unknown", settings)
    if user.locked_until is not None and user.locked_until > now:
        return _fail(session, ip, now, user, "locked", settings)
    if not password_ok:
        return _fail(session, ip, now, user, "password", settings)
    if not user.is_active:
        return _fail(session, ip, now, user, "inactive", settings)
    if user.totp_enabled:
        secret = _totp_secret(box, user)
        step = verify_totp(secret, totp_code or "", now, user.totp_last_step) if secret else None
        if step is None:
            return _fail(session, ip, now, user, "totp", settings)
        user.totp_last_step = step
    elif settings.auth_require_totp:
        return _fail(session, ip, now, user, "totp_not_enrolled", settings)

    if user.password_hash and needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    token = secrets.token_urlsafe(32)
    csrf = csrf_for(token)
    us = UserSession(
        tenant_id=user.tenant_id, user_id=user.id, token_hash=token_hash(token),
        csrf_hash=token_hash(csrf), last_seen_at=now,
        expires_at=now + timedelta(hours=settings.auth_session_absolute_hours),
        ip=ip[:64], user_agent=_clip(user_agent, 200),
    )  # fmt: skip
    session.add(us)
    session.flush()
    record(session, user.tenant_id, actor=Actor.user(user.id), event_type=EventType.AUTH_LOGIN,
           target=f"user:{user.id}", payload={"session": str(us.id), "ip": ip,
                                              "totp": user.totp_enabled})  # fmt: skip
    return LoginResult(LoginOutcome.OK, us, user, token, csrf)


# --- every request -----------------------------------------------------------------------------
def authenticate(session: Session, settings: Settings, token: str | None,
                 now: datetime) -> Authenticated | None:  # fmt: skip
    if not token or len(token) > 100:
        return None
    us = session.scalars(
        select(UserSession).where(UserSession.token_hash == token_hash(token)),
        execution_options={UNSCOPED_OPTION: True},  # the token is the lookup key
    ).one_or_none()
    if us is None or us.revoked_at is not None or us.expires_at <= now:
        return None
    if us.last_seen_at + timedelta(minutes=settings.auth_session_idle_minutes) <= now:
        return None
    user = session.scalars(
        select(User).where(User.id == us.user_id, User.tenant_id == us.tenant_id),
        execution_options={TENANT_OPTION: us.tenant_id},
    ).one_or_none()
    tenant = session.get(Tenant, us.tenant_id)
    if user is None or not user.is_active or tenant is None or not tenant.is_active:
        return None
    if now - us.last_seen_at >= TOUCH_EVERY:
        us.last_seen_at = now
    return Authenticated(us, user)


def check_csrf(us: UserSession, header: str | None) -> bool:
    return bool(header) and secrets.compare_digest(us.csrf_hash, token_hash(header or ""))


def logout(session: Session, auth: Authenticated, now: datetime) -> None:
    auth.session.revoked_at = now
    record(session, auth.user.tenant_id, actor=Actor.user(auth.user.id),
           event_type=EventType.AUTH_LOGOUT, target=f"user:{auth.user.id}",
           payload={"session": str(auth.session.id)})  # fmt: skip


def revoke_sessions(session: Session, tenant_id: uuid.UUID, user_id: uuid.UUID,
                    now: datetime) -> int:  # fmt: skip
    res = session.execute(
        update(UserSession)
        .where(UserSession.tenant_id == tenant_id, UserSession.user_id == user_id,
               UserSession.revoked_at.is_(None))
        .values(revoked_at=now),
        execution_options={TENANT_OPTION: tenant_id},
    )  # fmt: skip
    return int(getattr(res, "rowcount", 0) or 0)


# --- credentials (CLI now, self-service later) -------------------------------------------------
def set_password(session: Session, tenant_id: uuid.UUID, email: str, password: str, *,
                 actor: Actor, now: datetime) -> User:  # fmt: skip
    user = get_user(session, tenant_id, email)
    user.password_hash = hash_password(password)  # raises PasswordPolicyError
    user.password_changed_at = now
    user.failed_logins = 0
    user.locked_until = None
    ended = revoke_sessions(session, tenant_id, user.id, now)
    record(session, tenant_id, actor=actor, event_type=EventType.USER_PASSWORD_SET,
           target=f"user:{user.id}", payload={"sessions_ended": ended})  # fmt: skip
    return user


def _totp_context(user: User) -> str:
    return _TOTP_CONTEXT.format(user_id=user.id)


def _totp_secret(box: SecretBox, user: User) -> str | None:
    if not user.totp_secret:
        return None
    try:
        return box.decrypt(user.totp_secret, context=_totp_context(user)).decode()
    except SecretBoxError:
        return None


def enroll_totp(session: Session, box: SecretBox, tenant_id: uuid.UUID, email: str, *,
                actor: Actor, now: datetime) -> tuple[User, str, str]:  # fmt: skip
    """A new TOTP secret (replaces any old one). Returns the user, the secret and the
    otpauth:// URI, to be shown once to the user for their authenticator app."""
    user = get_user(session, tenant_id, email)
    secret = new_totp_secret()
    user.totp_secret = box.encrypt(secret.encode(), context=_totp_context(user))
    user.totp_enabled = True
    user.totp_last_step = None
    ended = revoke_sessions(session, tenant_id, user.id, now)
    record(session, tenant_id, actor=actor, event_type=EventType.USER_TOTP_CHANGED,
           target=f"user:{user.id}",
           payload={"enabled": True, "sessions_ended": ended})  # fmt: skip
    return user, secret, provisioning_uri(secret, f"{user.email}")


def remove_totp(session: Session, tenant_id: uuid.UUID, email: str, *, actor: Actor,
                now: datetime) -> User:  # fmt: skip
    user = get_user(session, tenant_id, email)
    user.totp_secret = None
    user.totp_enabled = False
    user.totp_last_step = None
    ended = revoke_sessions(session, tenant_id, user.id, now)
    record(session, tenant_id, actor=actor, event_type=EventType.USER_TOTP_CHANGED,
           target=f"user:{user.id}",
           payload={"enabled": False, "sessions_ended": ended})  # fmt: skip
    return user
