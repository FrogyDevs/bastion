"""One error format for the whole API: {"error": {"code": "...", "message": "..."}}.

Validation errors list the offending fields but never echo the submitted values
(they may be passwords or TOTP codes).
"""

from __future__ import annotations

from typing import Any

import psycopg.errors
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DataError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.users import UserError
from app.detect.incidents import IncidentNotFoundError
from app.detect.incidents import InvalidTransitionError as IncidentTransitionError
from app.respond.approvals import (
    ApprovalError,
    InvalidTransitionError,
    NotAllowedError,
    ProposalNotFoundError,
)

_CODES = {400: "bad_request", 401: "unauthenticated", 403: "forbidden", 404: "not_found",
          405: "method_not_allowed", 409: "conflict", 413: "too_large", 422: "invalid_request",
          429: "rate_limited", 503: "unavailable"}  # fmt: skip


class ApiError(Exception):
    def __init__(self, status: int, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code or _CODES.get(status, "error")
        self.message = message


def error_response(status: int, message: str, code: str | None = None,
                   **extra: Any) -> JSONResponse:  # fmt: skip
    body: dict[str, Any] = {"code": code or _CODES.get(status, "error"), "message": message}
    body.update(extra)
    return JSONResponse(status_code=status, content={"error": body})


def install(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api(_: Request, exc: ApiError) -> JSONResponse:
        return error_response(exc.status, exc.message, exc.code)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        return error_response(exc.status_code, str(exc.detail))

    @app.exception_handler(RequestValidationError)
    async def _invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
        fields = [{"field": ".".join(str(p) for p in e.get("loc", ())), "problem": e.get("msg")}
                  for e in exc.errors()][:20]  # fmt: skip
        return error_response(422, "the request is not valid", fields=fields)

    @app.exception_handler(NotAllowedError)
    async def _not_allowed(_: Request, exc: NotAllowedError) -> JSONResponse:
        return error_response(403, str(exc))

    @app.exception_handler(ProposalNotFoundError)
    @app.exception_handler(IncidentNotFoundError)
    async def _missing(_: Request, exc: Exception) -> JSONResponse:
        return error_response(404, "not found")

    @app.exception_handler(InvalidTransitionError)
    @app.exception_handler(IncidentTransitionError)
    @app.exception_handler(ApprovalError)
    async def _conflict(_: Request, exc: Exception) -> JSONResponse:
        return error_response(409, str(exc)[:300])

    @app.exception_handler(DataError)
    async def _data(_: Request, exc: DataError) -> JSONResponse:
        # Backstop: input the database cannot store (e.g. NUL, bad encoding) is the
        # client's fault, not a server error. Anything else stays a 500.
        if isinstance(exc.orig, (psycopg.errors.UntranslatableCharacter,
                                 psycopg.errors.CharacterNotInRepertoire)):  # fmt: skip
            return error_response(400, "the request contains characters that cannot be stored")
        raise exc

    @app.exception_handler(UserError)
    @app.exception_handler(ValueError)
    async def _bad(_: Request, exc: Exception) -> JSONResponse:
        return error_response(400, str(exc)[:300])
