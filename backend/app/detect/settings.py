"""Per-tenant rule settings: what the UI shows and changes (WP-23).

The tenant setting `rules` holds `{rule_id: {...}}` overrides (see engine.py).
Every change is validated against the rule's config model and audited.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import Any

from pydantic import ValidationError

from app.audit import Actor, EventType, record
from app.core.repositories import SettingRepository
from app.detect.base import Rule
from app.detect.engine import RULES_SETTING, load_rule_configs, validate_override
from app.detect.rules import ALL_RULES

_BASE_FIELDS = ("enabled", "severity")


class UnknownRuleError(LookupError):
    pass


def find_rule(rule_id: str) -> Rule:
    rule = next((r for r in ALL_RULES if r.id == rule_id), None)
    if rule is None:
        raise UnknownRuleError(rule_id)
    return rule


def _fields(rule: Rule) -> dict[str, Any]:
    """The rule's own tunables as JSON Schema properties (without enabled/severity)."""
    schema = rule.config_model.model_json_schema()
    props = schema.get("properties", {})
    return {k: v for k, v in props.items() if k not in _BASE_FIELDS}


def _overrides(session: Any, tenant_id: uuid.UUID) -> dict[str, Any]:
    stored = SettingRepository(session, tenant_id).get_value(RULES_SETTING, {})
    return dict(stored) if isinstance(stored, Mapping) else {}


def rule_settings(session: Any, tenant_id: uuid.UUID) -> list[dict[str, Any]]:
    configs = load_rule_configs(session, tenant_id)
    overrides = _overrides(session, tenant_id)
    out = []
    for rule in ALL_RULES:
        cfg = configs[rule.id]
        defaults = rule.config_model().model_dump(mode="json", exclude=set(_BASE_FIELDS))
        out.append(
            {
                "id": rule.id,
                "name": rule.name,
                "description": rule.description,
                "mitre": list(rule.mitre),
                "default_severity": rule.default_severity.value,
                "enabled": cfg.enabled,
                "severity": (cfg.severity or rule.default_severity).value,
                "severity_overridden": cfg.severity is not None,
                "config": cfg.model_dump(mode="json", exclude=set(_BASE_FIELDS)),
                "defaults": defaults,
                "fields": _fields(rule),
                "customized": bool(overrides.get(rule.id)),
            }
        )
    return out


def _clean_errors(exc: ValidationError) -> str:
    """Field and message only: never echo the submitted value."""
    parts = [f"{'.'.join(str(p) for p in e['loc']) or 'config'}: {e['msg']}" for e in exc.errors()]
    return "; ".join(parts[:5])


def set_rule_override(
    session: Any,
    tenant_id: uuid.UUID,
    rule_id: str,
    override: Mapping[str, Any] | None,
    *,
    actor: Actor,
) -> dict[str, Any]:
    """Replace the rule's override (None or {} resets it to the defaults). Audited."""
    rule = find_rule(rule_id)
    new = dict(override or {})
    try:
        validate_override(rule, new)
    except ValidationError as exc:
        raise ValueError(f"invalid settings for {rule.id}: {_clean_errors(exc)}") from None
    except TypeError as exc:
        raise ValueError(str(exc)) from None
    overrides = _overrides(session, tenant_id)
    previous = overrides.get(rule.id)
    if (previous or {}) != new:
        if new:
            overrides[rule.id] = new
        else:
            overrides.pop(rule.id, None)
        SettingRepository(session, tenant_id).set_value(RULES_SETTING, overrides)
        record(
            session,
            tenant_id,
            actor=actor,
            event_type=EventType.SETTINGS_CHANGED,
            target=f"tenant:{tenant_id}",
            payload={"key": f"{RULES_SETTING}.{rule.id}", "old": previous, "new": new or None},
        )
    return next(r for r in rule_settings(session, tenant_id) if r["id"] == rule.id)
