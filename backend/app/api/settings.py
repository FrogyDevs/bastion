"""Tenant settings beyond response (WP-23): rules, protected accounts, retention,
notification recipients, the executor key, and the labeled-incident export.

Everyone in the tenant can read settings; only admins change them. Every change
is audited by the service it delegates to.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from app.api.deps import Admin, AppSettings, Auth, DbSession, actor, now
from app.api.errors import ApiError
from app.api.schemas import (
    ExecutorKeyIn,
    NotificationsIn,
    ProtectedIn,
    RetentionIn,
    RuleOverrideIn,
)
from app.core.keys import get_secretbox
from app.detect.settings import UnknownRuleError, rule_settings, set_rule_override
from app.enrich.context import DEFAULT_PROTECTED, protected_accounts, set_protected_accounts
from app.evalset.export import export_labeled
from app.ingest.retention import MAX_DAYS, MIN_DAYS, retention_days, set_retention_days
from app.notify.settings import notification_settings, set_notification_settings
from app.respond.settings import response_settings
from app.respond.ssh import ensure_executor_key, executor_key

router = APIRouter(tags=["settings"])


# --- rules -------------------------------------------------------------------------------------
@router.get("/settings/rules")
def get_rules(auth: Auth, session: DbSession) -> list[dict[str, Any]]:
    return rule_settings(session, auth.user.tenant_id)


@router.put("/settings/rules/{rule_id}")
def put_rule(rule_id: str, body: RuleOverrideIn, auth: Admin,
             session: DbSession) -> dict[str, Any]:  # fmt: skip
    try:
        return set_rule_override(session, auth.user.tenant_id, rule_id, body.override,
                                 actor=actor(auth))  # fmt: skip
    except UnknownRuleError:
        raise ApiError(404, "not found") from None


# --- protected accounts ------------------------------------------------------------------------
def _protected(session: DbSession, tenant_id: Any) -> dict[str, Any]:
    return {"always": list(DEFAULT_PROTECTED),
            "accounts": [a for a in protected_accounts(session, tenant_id)
                         if a not in DEFAULT_PROTECTED]}  # fmt: skip


@router.get("/settings/protected-accounts")
def get_protected(auth: Auth, session: DbSession) -> dict[str, Any]:
    return _protected(session, auth.user.tenant_id)


@router.put("/settings/protected-accounts")
def put_protected(body: ProtectedIn, auth: Admin, session: DbSession) -> dict[str, Any]:
    tenant_id = auth.user.tenant_id
    wanted = {a.strip() for a in body.accounts if a.strip()} - set(DEFAULT_PROTECTED)
    current = set(_protected(session, tenant_id)["accounts"])
    set_protected_accounts(session, tenant_id, add=sorted(wanted - current),
                           remove=sorted(current - wanted), actor=actor(auth))  # fmt: skip
    return _protected(session, tenant_id)


# --- retention ---------------------------------------------------------------------------------
@router.get("/settings/retention")
def get_retention(auth: Auth, session: DbSession, settings: AppSettings) -> dict[str, int]:
    days = retention_days(session, auth.user.tenant_id, settings.retention_days_default)
    return {"days": days, "default": settings.retention_days_default, "min": MIN_DAYS,
            "max": MAX_DAYS}  # fmt: skip


@router.put("/settings/retention")
def put_retention(body: RetentionIn, auth: Admin, session: DbSession,
                  settings: AppSettings) -> dict[str, int]:  # fmt: skip
    set_retention_days(session, auth.user.tenant_id, body.days,
                       default=settings.retention_days_default, actor=actor(auth))  # fmt: skip
    return get_retention(auth, session, settings)


# --- notifications -----------------------------------------------------------------------------
@router.get("/settings/notifications")
def get_notifications(auth: Auth, session: DbSession) -> dict[str, Any]:
    return notification_settings(session, auth.user.tenant_id).public()


@router.put("/settings/notifications")
def put_notifications(body: NotificationsIn, auth: Admin, session: DbSession) -> dict[str, Any]:
    return set_notification_settings(session, auth.user.tenant_id,
                                     body.model_dump(exclude_none=True),
                                     actor=actor(auth)).public()  # fmt: skip


# --- response: the steps to install bastion-action on a server ---------------------------------
def _install(session: DbSession, tenant_id: Any) -> dict[str, Any]:
    key = executor_key(session, tenant_id)
    cfg = response_settings(session, tenant_id)
    allow = " ".join(f"--allow {n}" for n in cfg.soc_networks) or "--allow <bastion address>/32"
    command = (f'sudo sh install-response.sh --public-key "{key.public_key}" {allow}'
               if key else None)  # fmt: skip
    return {
        "executor_key": None if key is None else {
            "public_key": key.public_key, "fingerprint": key.fingerprint,
            "created_at": key.created_at},
        "command": command,
        "files": ["server-kit/bastion-action", "server-kit/install-response.sh"],
        "soc_networks_set": bool(cfg.soc_networks),
    }  # fmt: skip


@router.get("/settings/response/install")
def get_install(auth: Auth, session: DbSession) -> dict[str, Any]:
    return _install(session, auth.user.tenant_id)


@router.post("/settings/response/executor-key")
def post_executor_key(body: ExecutorKeyIn, auth: Admin, session: DbSession,
                      settings: AppSettings) -> dict[str, Any]:  # fmt: skip
    """Create the tenant's executor key (or replace it: servers then need the new one)."""
    ensure_executor_key(session, get_secretbox(settings), auth.user.tenant_id,
                        actor=actor(auth), rotate=body.rotate)  # fmt: skip
    return _install(session, auth.user.tenant_id)


# --- labeled incidents for /eval ---------------------------------------------------------------
@router.get("/eval/export")
def export(
    auth: Admin, session: DbSession, since: datetime | None = None
) -> JSONResponse:
    """Incidents with analyst feedback as redacted eval scenarios (admins only)."""
    result = export_labeled(session, auth.user.tenant_id, actor=actor(auth), since=since)
    when = now()
    body = {"exported_at": when.isoformat(), "schema_version": 1,
            "scenarios": result.scenarios, "skipped": result.skipped}  # fmt: skip
    name = f"bastion-labels-{when:%Y%m%d-%H%M}.json"
    return JSONResponse(body, headers={"Content-Disposition": f'attachment; filename="{name}"'})
