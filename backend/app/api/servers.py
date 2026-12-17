"""Monitored servers: list with health, add, enroll, test, context, SSH, revoke (WP-23).

Everyone in the tenant can see servers and run the read-only test; only admins
change anything. Routers validate and delegate: the logic lives in
app.ingest.enrollment, app.ingest.checks, app.enrich.context and app.respond.ssh.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter
from pydantic import ValidationError
from sqlalchemy import select

from app.api.deps import Admin, AppSettings, Auth, DbSession, actor, now
from app.api.errors import ApiError
from app.api.schemas import (
    EnrollIn,
    EnrollOut,
    RevokeIn,
    ServerContextIn,
    ServerDetailOut,
    ServerIn,
    ServerSshIn,
    ServerTestOut,
)
from app.core.config import ConfigError
from app.core.keys import get_secretbox
from app.core.tenancy import TENANT_OPTION
from app.enrich.context import set_server_context
from app.ingest.checks import checks_public, server_checks
from app.ingest.enrollment import (
    ServerStateError,
    add_server,
    create_enrollment,
    revoke_server,
)
from app.ingest.storage import server_health
from app.models import Server
from app.respond.ssh import configure_server_ssh, key_fingerprint

router = APIRouter(prefix="/servers", tags=["servers"])
HEALTH_WINDOW_S = 900


def _server(session: DbSession, tenant_id: uuid.UUID, server_id: uuid.UUID) -> Server:
    server = session.scalars(
        select(Server).where(Server.id == server_id, Server.tenant_id == tenant_id),
        execution_options={TENANT_OPTION: tenant_id},
    ).one_or_none()
    if server is None:
        raise ApiError(404, "not found")
    return server


def _detail(s: Server, health: Any | None) -> ServerDetailOut:
    return ServerDetailOut(
        id=s.id, name=s.name, status=s.status.value, hostname=s.reported_hostname,
        os=s.reported_os, last_seen_at=s.last_seen_at, cert_not_after=s.cert_not_after,
        role=s.role, criticality=s.criticality, ssh_host=s.ssh_host,
        ssh_host_key_pinned=bool(s.ssh_host_key), silence_threshold_s=s.silence_threshold_s,
        ssh_port=s.ssh_port,
        ssh_host_key=key_fingerprint(s.ssh_host_key) if s.ssh_host_key else None,
        maintenance_windows=[str(w) for w in (s.maintenance_windows or [])],
        admin_networks=[str(n) for n in (s.admin_networks or [])],
        messages_15m=health.messages if health else 0,
        unparsed_pct=round(health.parse_failure_rate * 100, 1) if health else 0.0,
        enrolled_at=s.enrolled_at, revoked_at=s.revoked_at,
    )  # fmt: skip


@router.get("", response_model=list[ServerDetailOut])
def list_servers(auth: Auth, session: DbSession) -> list[ServerDetailOut]:
    tenant_id = auth.user.tenant_id
    health = {h.server_id: h for h in server_health(session, tenant_id, now(), HEALTH_WINDOW_S)}
    servers = session.scalars(
        select(Server).where(Server.tenant_id == tenant_id).order_by(Server.name),
        execution_options={TENANT_OPTION: tenant_id},
    )
    return [_detail(s, health.get(s.id)) for s in servers]


@router.post("", response_model=ServerDetailOut, status_code=201)
def create_server(body: ServerIn, auth: Admin, session: DbSession) -> ServerDetailOut:
    server = add_server(session, auth.user.tenant_id, name=body.name, actor=actor(auth),
                        silence_threshold_s=body.silence_threshold_s)  # fmt: skip
    return _detail(server, None)


@router.post("/{server_id}/enroll", response_model=EnrollOut)
def enroll(server_id: uuid.UUID, body: EnrollIn, auth: Admin, session: DbSession,
           settings: AppSettings) -> EnrollOut:  # fmt: skip
    """A single-use install command. Shown once: the token is not stored in clear."""
    server = _server(session, auth.user.tenant_id, server_id)
    try:
        offer = create_enrollment(session, settings, get_secretbox(settings), auth.user.tenant_id,
                                  server.id, actor=actor(auth), ttl_s=body.ttl_s)  # fmt: skip
    except ServerStateError as exc:
        raise ApiError(409, str(exc)) from None
    except (ConfigError, OSError):
        raise ApiError(503, "enrollment is not configured on this Bastion", "unavailable") from None
    return EnrollOut(command=offer.command, expires_at=offer.expires_at,
                     with_auditd=f"{offer.command} --with-auditd")  # fmt: skip


@router.post("/{server_id}/test", response_model=ServerTestOut)
def test_server(server_id: uuid.UUID, auth: Auth, session: DbSession) -> ServerTestOut:
    """Read-only checks from what Bastion stored; nothing is sent to the server."""
    when = now()
    server = _server(session, auth.user.tenant_id, server_id)
    result = checks_public(server_checks(session, auth.user.tenant_id, server.id, when))
    return ServerTestOut(result=result["result"], checks=result["checks"], checked_at=when)


@router.put("/{server_id}/context", response_model=ServerDetailOut)
def set_context(server_id: uuid.UUID, body: ServerContextIn, auth: Admin,
                session: DbSession) -> ServerDetailOut:  # fmt: skip
    server = _server(session, auth.user.tenant_id, server_id)
    changes: dict[str, object] = body.model_dump(exclude_none=True, exclude={"clear_role"})
    if body.clear_role:
        changes["role"] = None
    try:
        set_server_context(session, auth.user.tenant_id, server.id, changes, actor=actor(auth))
    except ValidationError as exc:  # field and message only, never the input
        err = exc.errors()[0]
        raise ApiError(400, f"{'.'.join(map(str, err['loc'][:2]))}: {err['msg']}") from None
    return _detail(server, None)


@router.put("/{server_id}/ssh", response_model=ServerDetailOut)
def set_ssh(server_id: uuid.UUID, body: ServerSshIn, auth: Admin,
            session: DbSession) -> ServerDetailOut:  # fmt: skip
    server = _server(session, auth.user.tenant_id, server_id)
    configure_server_ssh(session, server, actor=actor(auth), host=body.host, port=body.port,
                         host_key=body.host_key)  # fmt: skip
    return _detail(server, None)


@router.post("/{server_id}/revoke", response_model=ServerDetailOut)
def revoke(server_id: uuid.UUID, body: RevokeIn, auth: Admin,
           session: DbSession) -> ServerDetailOut:  # fmt: skip
    server = _server(session, auth.user.tenant_id, server_id)
    server = revoke_server(session, auth.user.tenant_id, server.id, actor=actor(auth),
                           reason=body.reason)  # fmt: skip
    return _detail(server, None)


