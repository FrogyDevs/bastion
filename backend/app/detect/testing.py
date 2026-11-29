"""Helpers for rule unit tests: build sample events and run one rule on them.

    from app.detect.testing import event, run_rule
    alerts = run_rule(MyRule(), [event("ssh_login", outcome="failure", src_ip="203.0.113.9")])

`run_rule` behaves like the engine: it validates the config override, keeps
only the rule's event types and passes events oldest first.
"""

from __future__ import annotations

import itertools
import uuid
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from app.detect.base import AlertDraft, EventView, Rule, RuleContext

SERVER = uuid.UUID("00000000-0000-4000-8000-000000000001")
OTHER_SERVER = uuid.UUID("00000000-0000-4000-8000-000000000002")
TENANT = uuid.UUID("00000000-0000-4000-8000-0000000000aa")
T0 = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
_ids = itertools.count(1)


def event(
    type: str,
    *,
    at: datetime | timedelta = timedelta(0),
    server_id: uuid.UUID = SERVER,
    **fields: Any,
) -> EventView:
    """An event at `at` (a datetime, or an offset from T0)."""
    time = T0 + at if isinstance(at, timedelta) else at
    return EventView(id=next(_ids), server_id=server_id, time=time, type=type, **fields)


def run_rule(
    rule: Rule,
    events: Iterable[EventView],
    *,
    config: Mapping[str, Any] | None = None,
    now: datetime | None = None,
    tenant_id: uuid.UUID = TENANT,
) -> list[AlertDraft]:
    cfg = rule.config_model.model_validate(dict(config or {}))
    selected = sorted(
        (
            e
            for e in events
            if e.type in rule.event_types and (rule.outcomes is None or e.outcome in rule.outcomes)
        ),
        key=lambda e: (e.time, e.id),
    )
    when = now or (selected[-1].time if selected else T0)
    return rule.evaluate(selected, RuleContext(tenant_id, when, cfg))
