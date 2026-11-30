"""Public enrollment endpoints, called by the install script on a server.

Authentication is the single-use enrollment token (Authorization: Bearer).
Routers only validate and delegate (app.ingest.enrollment holds the logic).
"""

from __future__ import annotations

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse, Response
from sqlalchemy.orm import Session

from app.core.config import ConfigError, Settings, get_settings
from app.core.db import get_session
from app.core.keys import get_secretbox
from app.ingest.ca import MAX_CSR_BYTES, CsrError
from app.ingest.enrollment import EnrollmentError, enroll, install_script_path

log = logging.getLogger(__name__)
router = APIRouter(prefix="/enroll", tags=["enrollment"])

_BAD_TOKEN = "enrollment token is invalid, used or expired"  # noqa: S105 - message, not a secret


async def _read_limited(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > limit):
        raise HTTPException(status_code=413, detail="request body too large")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > limit:
            raise HTTPException(status_code=413, detail="request body too large")
    return bytes(body)


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail=_BAD_TOKEN)
    return authorization.removeprefix("Bearer ").strip()


@router.get("/install.sh", response_class=PlainTextResponse)
def install_script(settings: Annotated[Settings, Depends(get_settings)]) -> Response:
    try:
        content = install_script_path(settings).read_text(encoding="utf-8")
    except OSError:
        log.error("install script missing", extra={"server_kit_dir": settings.server_kit_dir})
        raise HTTPException(status_code=503, detail="enrollment is not configured") from None
    return Response(content=content, media_type="text/x-shellscript; charset=utf-8")


@router.post("", response_class=PlainTextResponse)
async def enroll_server(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    session: Annotated[Session, Depends(get_session)],
    authorization: Annotated[str | None, Header()] = None,
    x_bastion_hostname: Annotated[str | None, Header(max_length=255)] = None,
    x_bastion_os: Annotated[str | None, Header(max_length=255)] = None,
    x_bastion_ssh_host_key: Annotated[str | None, Header(max_length=4000)] = None,
) -> Response:
    token = _bearer(authorization)
    csr_pem = await _read_limited(request, MAX_CSR_BYTES)
    try:
        box = get_secretbox(settings)
        result = enroll(
            session,
            settings,
            box,
            token=token,
            csr_pem=csr_pem,
            reported_hostname=x_bastion_hostname,
            reported_os=x_bastion_os,
            ssh_host_key=x_bastion_ssh_host_key,
        )
    except EnrollmentError:
        raise HTTPException(status_code=401, detail=_BAD_TOKEN) from None
    except CsrError as exc:
        # Checked before the token is consumed, so the admin can retry.
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except ConfigError as exc:
        log.error("enrollment not configured", extra={"error": str(exc)})
        raise HTTPException(status_code=503, detail="enrollment is not configured") from None
    session.commit()
    return Response(content=result.as_text(), media_type="text/plain; charset=utf-8")
