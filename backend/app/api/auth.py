"""Login, logout and the current session."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

from app.api.deps import (
    SESSION_COOKIE,
    AppSettings,
    Auth,
    DbSession,
    client_ip,
    now,
)
from app.api.errors import error_response
from app.api.schemas import LoginIn, OkOut, SessionOut, UserOut
from app.auth.service import LoginOutcome, csrf_for, login, logout
from app.core.keys import get_secretbox

router = APIRouter(prefix="/auth", tags=["auth"])
LOGIN_FAILED = "login failed: check tenant, e-mail, password and code, or try again later"


@router.post(
    "/login",
    response_model=SessionOut,
    responses={401: {"description": "login failed"}, 429: {"description": "throttled"}},
)
def do_login(body: LoginIn, request: Request, session: DbSession,
             settings: AppSettings) -> SessionOut | JSONResponse:  # fmt: skip
    result = login(session, get_secretbox(settings), settings, tenant_slug=body.tenant,
                   email=body.email, password=body.password, totp_code=body.totp,
                   ip=client_ip(request), user_agent=request.headers.get("user-agent"),
                   now=now())  # fmt: skip
    if result.outcome is LoginOutcome.THROTTLED:
        return error_response(429, "too many failed logins from this address, try later")
    if result.outcome is not LoginOutcome.OK:
        return error_response(401, LOGIN_FAILED, code="login_failed")
    assert result.session and result.user and result.token and result.csrf  # noqa: S101
    out = SessionOut(user=UserOut.of(result.user), csrf_token=result.csrf,
                     expires_at=result.session.expires_at,
                     idle_minutes=settings.auth_session_idle_minutes)  # fmt: skip
    response = JSONResponse(out.model_dump(mode="json"))
    response.set_cookie(
        SESSION_COOKIE, result.token, httponly=True, secure=settings.auth_cookie_secure,
        samesite="strict", path="/",
        max_age=int(timedelta(hours=settings.auth_session_absolute_hours).total_seconds()),
    )  # fmt: skip
    return response


@router.post("/logout", response_model=OkOut)
def do_logout(auth: Auth, session: DbSession, settings: AppSettings) -> Response:
    logout(session, auth, now())
    response = JSONResponse(OkOut().model_dump())
    response.delete_cookie(SESSION_COOKIE, path="/", secure=settings.auth_cookie_secure,
                           httponly=True, samesite="strict")  # fmt: skip
    return response


@router.get("/me", response_model=SessionOut)
def me(auth: Auth, request: Request, settings: AppSettings) -> SessionOut:
    token = request.cookies.get(SESSION_COOKIE, "")
    return SessionOut(user=UserOut.of(auth.user), csrf_token=csrf_for(token),
                      expires_at=auth.session.expires_at,
                      idle_minutes=settings.auth_session_idle_minutes)  # fmt: skip
