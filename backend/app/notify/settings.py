"""Who gets told about incidents, and when (tenant setting `notifications`).

WP-23 lets admins edit the recipients and the minimum severity; WP-24 sends the
mail. Defaults are quiet: no recipients, so nothing is sent until an admin adds
one. Every change is audited.
"""

from __future__ import annotations

import re
import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.repositories import SettingRepository
from app.detect.base import Severity

NOTIFY_SETTING = "notifications"
MAX_RECIPIENTS = 20
# Deliberately plain: one @, no spaces or control characters, a dotted domain.
_EMAIL = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")


class NotificationSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    recipients: tuple[str, ...] = Field(default=(), max_length=MAX_RECIPIENTS)
    # New incidents at or above this severity send a mail (or go into the digest).
    min_severity: Severity = Severity.HIGH
    # "immediate": one mail per incident (throttled); "daily": one summary a day.
    mode: Literal["immediate", "daily"] = "immediate"
    # Flood guard: at most this many incident mails per hour, then one summary.
    max_per_hour: int = Field(default=10, ge=1, le=100)

    @field_validator("recipients")
    @classmethod
    def _emails(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        clean: list[str] = []
        for raw in v:
            addr = raw.strip()
            if len(addr) > 254 or not _EMAIL.fullmatch(addr):
                raise ValueError("each recipient must be a plain e-mail address")
            if addr.lower() not in (c.lower() for c in clean):
                clean.append(addr)
        return tuple(clean)

    def public(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


def notification_settings(session: Session, tenant_id: uuid.UUID) -> NotificationSettings:
    stored = SettingRepository(session, tenant_id).get_value(NOTIFY_SETTING, None)
    if not isinstance(stored, dict):
        return NotificationSettings()
    try:
        return NotificationSettings.model_validate(stored)
    except ValidationError:
        return NotificationSettings()


def set_notification_settings(
    session: Session, tenant_id: uuid.UUID, changes: dict[str, Any], *, actor: Actor
) -> NotificationSettings:
    """Merge `changes` into the tenant's settings. Raises ValueError on invalid input."""
    old = notification_settings(session, tenant_id)
    try:
        new = NotificationSettings.model_validate({**old.public(), **changes})
    except ValidationError as exc:
        err = exc.errors()[0]
        raise ValueError(f"{'.'.join(str(p) for p in err['loc'][:1])}: {err['msg']}") from None
    if new != old:
        SettingRepository(session, tenant_id).set_value(NOTIFY_SETTING, new.public())
        record(
            session,
            tenant_id,
            actor=actor,
            event_type=EventType.SETTINGS_CHANGED,
            target=f"tenant:{tenant_id}",
            payload={"key": NOTIFY_SETTING, "old": old.public(), "new": new.public()},
        )
    return new
