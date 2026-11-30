"""Per-tenant response settings (tenant setting `response`).

Defaults are the safe ones: response is off, and once switched on it starts in
dry-run mode (actions are approved and logged but not run). Both must be
changed on purpose, and every change is audited.
"""

from __future__ import annotations

import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, IPvAnyNetwork, ValidationError
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.repositories import SettingRepository

RESPONSE_SETTING = "response"


class RateLimits(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    per_hour: int = Field(default=10, ge=0, le=500, description="executed actions per tenant")
    per_server_per_hour: int = Field(default=5, ge=0, le=100)
    isolate_per_hour: int = Field(default=1, ge=0, le=20)


class ResponseSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = False
    dry_run: bool = True
    # Never blocked or isolated away: break-glass, office, VPN and SOC addresses.
    protected_networks: tuple[IPvAnyNetwork, ...] = ()
    # Where this Bastion installation reaches servers from (receiver, executor).
    soc_networks: tuple[IPvAnyNetwork, ...] = ()
    rate_limits: RateLimits = RateLimits()
    # Approval workflow (WP-20): unapproved proposals expire, approved ones must run soon.
    proposal_ttl_minutes: int = Field(default=1440, ge=5, le=10080)
    execute_within_minutes: int = Field(default=60, ge=1, le=1440)
    # High-risk or irreversible actions need a second, different admin.
    second_approval: bool = False

    def public(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


def response_settings(session: Session, tenant_id: uuid.UUID) -> ResponseSettings:
    stored = SettingRepository(session, tenant_id).get_value(RESPONSE_SETTING, None)
    if not isinstance(stored, dict):
        return ResponseSettings()
    try:
        return ResponseSettings.model_validate(stored)
    except ValidationError:
        # A broken setting must never widen what is allowed: fall back to "off".
        return ResponseSettings()


def set_response_settings(
    session: Session, tenant_id: uuid.UUID, changes: dict[str, Any], *, actor: Actor
) -> ResponseSettings:
    """Merge `changes` into the tenant's settings. Raises ValueError on invalid input."""
    old = response_settings(session, tenant_id)
    merged = {**old.public(), **changes}
    if "rate_limits" in changes:
        merged["rate_limits"] = {**old.rate_limits.model_dump(), **(changes["rate_limits"] or {})}
    try:
        new = ResponseSettings.model_validate(merged)
    except ValidationError as exc:
        raise ValueError(exc.errors()[0]["msg"]) from None
    if new != old:
        SettingRepository(session, tenant_id).set_value(RESPONSE_SETTING, new.public())
        record(
            session,
            tenant_id,
            actor=actor,
            event_type=EventType.SETTINGS_CHANGED,
            target=f"tenant:{tenant_id}",
            payload={"key": RESPONSE_SETTING, "old": old.public(), "new": new.public()},
        )
    return new
