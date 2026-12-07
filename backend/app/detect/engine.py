"""Detection engine: runs every enabled rule per tenant and stores alerts (WP-09).

Each run, per tenant and rule, the engine loads the rule's event types received
within the rule's lookback, calls `evaluate`, and upserts the drafts on
`(tenant_id, rule_id, dedup_key)`. The same events therefore give the same
alerts: re-running only updates `last_seen`, `event_count` and evidence when
they grew. New alerts are audited as `detection.alert_created`.

Isolation: each rule runs in its own savepoint. A rule that raises (or a bad
draft that fails to store) is rolled back and logged with its id; the other
rules and tenants carry on.

Per-tenant config: the tenant setting `rules` holds `{rule_id: {...}}`
overrides, validated against the rule's config model. An invalid override is
logged and the rule runs with its defaults.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from pydantic import ValidationError
from sqlalchemy import case, func, literal_column, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session
from sqlalchemy.sql.expression import Executable

from app.audit import Actor, EventType, record
from app.core.repositories import SettingRepository
from app.core.tenancy import TENANT_OPTION
from app.detect.base import AlertDraft, EventView, Rule, RuleConfig, RuleContext, display
from app.detect.rules import ALL_RULES
from app.models import Alert, Event, Tenant

log = logging.getLogger("app.detect")

RULES_SETTING = "rules"
ACTOR = Actor.system("detection")
EVENT_LIMIT = 50_000
MAX_DEDUP_KEY = 256


# --- config ----------------------------------------------------------------------------------
def validate_override(rule: Rule, override: Any) -> RuleConfig:
    """Raises ValidationError (or TypeError) for an invalid override."""
    if not isinstance(override, Mapping):
        raise TypeError(f"override for {rule.id} must be an object")
    return rule.config_model.model_validate(dict(override))


def load_rule_configs(
    session: Session, tenant_id: uuid.UUID, rules: Sequence[Rule] = ALL_RULES
) -> dict[str, RuleConfig]:
    stored = SettingRepository(session, tenant_id).get_value(RULES_SETTING, {})
    overrides = stored if isinstance(stored, Mapping) else {}
    configs: dict[str, RuleConfig] = {}
    for rule in rules:
        try:
            configs[rule.id] = validate_override(rule, overrides.get(rule.id, {}))
        except (ValidationError, TypeError):
            log.warning(
                "invalid rule override, using defaults",
                extra={"tenant_id": str(tenant_id), "rule_id": rule.id},
            )
            configs[rule.id] = rule.config_model()
    return configs


# --- events ----------------------------------------------------------------------------------
def to_view(e: Event) -> EventView:
    return EventView(
        id=e.id,
        server_id=e.server_id,
        time=e.time,
        type=e.type,
        category=e.category,
        source=e.source,
        outcome=e.outcome,
        actor_user=e.actor_user,
        actor_uid=e.actor_uid,
        actor_process=e.actor_process,
        src_ip=str(e.src_ip) if e.src_ip is not None else None,
        src_port=e.src_port,
        target_user=e.target_user,
        target_uid=e.target_uid,
        target_group=e.target_group,
        target_file=e.target_file,
        target_unit=e.target_unit,
        target_package=e.target_package,
        dst_ip=str(e.dst_ip) if e.dst_ip is not None else None,
        dst_port=e.dst_port,
        command=e.command,
        src_country=e.src_country,
        details=dict(e.details),
        received_at=e.received_at,
    )


def load_events(
    session: Session, tenant_id: uuid.UUID, rule: Rule, now: datetime, limit: int = EVENT_LIMIT
) -> list[EventView]:
    # Selected by receive time (our clock), so logs delivered late are still evaluated.
    stmt = select(Event).where(
        Event.type.in_(sorted(rule.event_types)),
        Event.received_at > now - rule.lookback,
        Event.received_at <= now,
    )
    if rule.outcomes is not None:
        stmt = stmt.where(Event.outcome.in_(sorted(rule.outcomes)))
    # Over the limit (e.g. during a flood) keep the newest events, then pass them oldest first.
    rows = session.scalars(
        stmt.order_by(Event.received_at.desc(), Event.id.desc()).limit(limit),
        execution_options={TENANT_OPTION: tenant_id},
    ).all()
    if len(rows) == limit:
        log.warning("event limit reached", extra={"tenant_id": str(tenant_id), "rule_id": rule.id})
    return sorted((to_view(e) for e in rows), key=lambda v: (v.time, v.id))


# --- alerts ----------------------------------------------------------------------------------
def _dedup_key(key: str) -> str:
    if len(key) <= MAX_DEDUP_KEY:
        return key
    return "sha256:" + hashlib.sha256(key.encode()).hexdigest()


def _alert_row(
    tenant_id: uuid.UUID, rule: Rule, config: RuleConfig, draft: AlertDraft
) -> dict[str, Any]:
    severity = config.severity or draft.severity or rule.default_severity
    return {
        "tenant_id": tenant_id,
        "rule_id": rule.id,
        "rule_version": rule.version,
        "dedup_key": _dedup_key(draft.dedup_key),
        "severity": severity,
        "title": display(draft.title, 200),
        "server_id": draft.server_id,
        "first_seen": draft.first_seen,
        "last_seen": draft.last_seen,
        "event_count": draft.event_count,
        "entities": draft.entities,
        "evidence_event_ids": draft.evidence,
    }


def store_alerts(
    session: Session,
    tenant_id: uuid.UUID,
    rule: Rule,
    config: RuleConfig,
    drafts: Sequence[AlertDraft],
) -> tuple[int, int]:
    """Upsert drafts; audit new alerts. Returns (created, updated)."""
    rows: dict[str, dict[str, Any]] = {}
    for d in drafts:
        row = _alert_row(tenant_id, rule, config, d)
        rows[row["dedup_key"]] = row  # one row per key per statement
    if not rows:
        return 0, 0
    table = Alert.__table__
    stmt = insert(Alert).values(list(rows.values()))
    new = stmt.excluded
    grew = new.event_count >= table.c.event_count
    upsert: Executable = stmt.on_conflict_do_update(
        constraint="uq_alerts_tenant_id_rule_id_dedup_key",
        set_={
            "first_seen": func.least(table.c.first_seen, new.first_seen),
            "last_seen": func.greatest(table.c.last_seen, new.last_seen),
            "event_count": func.greatest(table.c.event_count, new.event_count),
            "evidence_event_ids": case(
                (grew, new.evidence_event_ids), else_=table.c.evidence_event_ids
            ),
            "entities": case((grew, new.entities), else_=table.c.entities),
            "severity": func.greatest(table.c.severity, new.severity),
            "title": case((grew, new.title), else_=table.c.title),
            # Entities may have changed: enrich again (WP-15).
            "enriched_at": case((grew, None), else_=table.c.enriched_at),
            "updated_at": func.now(),
        },
        # Only touch the row when the finding actually grew.
        where=(new.last_seen > table.c.last_seen)
        | (new.event_count > table.c.event_count)
        | (new.severity > table.c.severity),
    ).returning(Alert.id, Alert.dedup_key, literal_column("(xmax = 0)").label("inserted"))
    created = updated = 0
    for alert_id, key, inserted in session.execute(
        upsert, execution_options={TENANT_OPTION: tenant_id}
    ):
        if not inserted:
            updated += 1
            continue
        created += 1
        row = rows[key]
        record(
            session,
            tenant_id,
            actor=ACTOR,
            event_type=EventType.ALERT_CREATED,
            target=f"alert:{alert_id}",
            payload={
                "rule_id": rule.id,
                "rule_version": rule.version,
                "severity": row["severity"].value,
                "title": row["title"],
                "event_count": row["event_count"],
            },
        )
    return created, updated


# --- runner ----------------------------------------------------------------------------------
@dataclass
class DetectStats:
    tenants: int = 0
    rules_run: int = 0
    created: int = 0
    updated: int = 0
    errors: int = 0
    failed_rules: Counter[str] = field(default_factory=Counter)


def run_rule(
    session: Session, tenant_id: uuid.UUID, rule: Rule, config: RuleConfig, now: datetime
) -> tuple[int, int]:
    events = load_events(session, tenant_id, rule, now)
    if not events:
        return 0, 0
    drafts = rule.evaluate(events, RuleContext(tenant_id, now, config))
    return store_alerts(session, tenant_id, rule, config, drafts)


def run_detection(
    session: Session, now: datetime, rules: Sequence[Rule] = ALL_RULES
) -> DetectStats:
    """One detection pass over every tenant. Caller commits."""
    stats = DetectStats()
    for tenant in session.scalars(select(Tenant).order_by(Tenant.slug)).all():
        stats.tenants += 1
        configs = load_rule_configs(session, tenant.id, rules)
        for rule in rules:
            config = configs[rule.id]
            if not config.enabled:
                continue
            stats.rules_run += 1
            try:
                with session.begin_nested():
                    created, updated = run_rule(session, tenant.id, rule, config, now)
            except Exception:
                stats.errors += 1
                stats.failed_rules[rule.id] += 1
                # Ids only: the exception text may contain log content.
                log.exception(
                    "rule failed", extra={"rule_id": rule.id, "tenant_id": str(tenant.id)}
                )
                continue
            stats.created += created
            stats.updated += updated
    return stats


def recent_alerts(session: Session, tenant_id: uuid.UUID, *, limit: int = 20) -> list[Alert]:
    return list(
        session.scalars(
            select(Alert).order_by(Alert.created_at.desc(), Alert.id.desc()).limit(limit),
            execution_options={TENANT_OPTION: tenant_id},
        )
    )
