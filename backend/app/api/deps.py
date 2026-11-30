"""Request dependencies: the logged-in user, roles, CSRF, the executor."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.api.errors import ApiError
from app.audit import Actor
from app.auth.service import Authenticated, authenticate, check_csrf
from app.core.config import Settings, get_settings
from app.core.db import get_session
from app.core.keys import get_secretbox
from app.models import UserRole
from app.respond.executor import Executor
from app.respond.ssh import OpenSshTransport, Transport

SESSION_COOKIE = "bastion_session"
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

DbSession = Annotated[Session, Depends(get_session)]
AppSettings = Annotated[Settings, Depends(get_settings)]


def now() -> datetime:
    return datetime.now(UTC)


def client_ip(request: Request) -> str:
    """The client address (X-Forwarded-For only from `trusted_proxies`, see main.py)."""
    return request.client.host if request.client else "unknown"


def current_auth(request: Request, session: DbSession, settings: AppSettings) -> Authenticated:
    auth = authenticate(session, settings, request.cookies.get(SESSION_COOKIE), now())
    if auth is None:
        raise ApiError(401, "please log in")
    if request.method not in SAFE_METHODS and not check_csrf(
        auth.session, request.headers.get(CSRF_HEADER)
    ):
        raise ApiError(403, "missing or wrong CSRF token", code="csrf")
    return auth


Auth = Annotated[Authenticated, Depends(current_auth)]


def require_admin(auth: Auth) -> Authenticated:
    if auth.user.role != UserRole.ADMIN:
        raise ApiError(403, "admins only")
    return auth


Admin = Annotated[Authenticated, Depends(require_admin)]


def actor(auth: Authenticated) -> Actor:
    return Actor.user(auth.user.id)


def get_transport() -> Transport:
    return OpenSshTransport()


def get_executor(session: DbSession, settings: AppSettings,
                 transport: Annotated[Transport, Depends(get_transport)]) -> Executor:  # fmt: skip
    return Executor(session, get_secretbox(settings), transport, commit=session.commit)


ExecutorDep = Annotated[Executor, Depends(get_executor)]
