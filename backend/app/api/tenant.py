"""The tenant's connection state, response settings and audit log."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Query

from app import queries
from app.api.deps import Admin, Auth, DbSession, actor
from app.api.schemas import AuditOut, PageOut, ResponseSettingsIn, ServerOut, TenantOut, page_out
from app.core.repositories import TenantStore
from app.respond.settings import response_settings, set_response_settings

router = APIRouter(tags=["tenant"])


@router.get("/tenant", response_model=TenantOut)
def tenant(auth: Auth, session: DbSession) -> TenantOut:
    t = TenantStore(session).get(auth.user.tenant_id)
    assert t is not None  # noqa: S101 - authenticate() checked the tenant
    cfg = response_settings(session, t.id)
    return TenantOut(id=t.id, name=t.name, slug=t.slug, response_enabled=cfg.enabled,
                     dry_run=cfg.dry_run,
                     servers=[ServerOut.of(s) for s in queries.servers(session, t.id)])  # fmt: skip


@router.get("/settings/response")
def get_response(auth: Auth, session: DbSession) -> dict[str, Any]:
    return response_settings(session, auth.user.tenant_id).public()


@router.put("/settings/response")
def put_response(body: ResponseSettingsIn, auth: Admin, session: DbSession) -> dict[str, Any]:
    changes = body.model_dump(exclude_none=True)
    if body.rate_limits is not None:
        changes["rate_limits"] = body.rate_limits.model_dump(exclude_none=True)
    new = set_response_settings(session, auth.user.tenant_id, changes, actor=actor(auth))
    return new.public()


@router.get("/audit", response_model=PageOut[AuditOut])
def audit(auth: Admin, session: DbSession,
          event: Annotated[str | None, Query(max_length=100, pattern=r"^[a-z_.]+$")] = None,
          target: Annotated[str | None, Query(max_length=500)] = None,
          limit: Annotated[int, Query(ge=1, le=queries.MAX_LIMIT)] = 50,
          offset: Annotated[int, Query(ge=0, le=10_000_000)] = 0) -> dict[str, object]:  # fmt: skip
    """Admins only: the log holds addresses and account ids."""
    p = queries.audit_entries(session, auth.user.tenant_id, event_prefix=event, target=target,
                              limit=limit, offset=offset)  # fmt: skip
    return page_out(p, AuditOut.of)
