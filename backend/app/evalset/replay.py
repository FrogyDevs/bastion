"""Replay a scenario through the real pipeline: store -> normalize -> detect -> group.

Each scenario runs in its own tenant with its own servers, so scenarios never
see each other. The worker's schedule is imitated: detection and grouping run
at 10-minute checkpoints after events arrive, and once more at the end.
Nothing here touches a real server.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.audit import Actor
from app.core.repositories import SettingRepository, TenantStore
from app.core.tenancy import TENANT_OPTION
from app.detect.base import Severity
from app.detect.engine import run_detection
from app.detect.incidents import group_alerts
from app.enrich.pipeline import enrich_alerts
from app.evalset.schema import Scenario
from app.ingest.enrollment import add_server
from app.ingest.normalize import normalize_pending
from app.ingest.sink import ReceivedMessage
from app.ingest.storage import mark_silent_servers, store_batch
from app.ingest.syslog import parse_syslog
from app.models import Alert, Incident, Server, ServerStatus
from app.triage.base import Triager
from app.triage.pipeline import triage_incidents

ACTOR = Actor.system("eval-replay")
CHECKPOINT = timedelta(minutes=10)
RECEIVE_DELAY = timedelta(seconds=1)


@dataclass(frozen=True)
class FiredAlert:
    rule_id: str
    severity: Severity
    title: str


@dataclass(frozen=True)
class FoundIncident:
    rules: frozenset[str]
    severity: Severity
    stages: tuple[str, ...]
    title: str


@dataclass(frozen=True)
class ReplayResult:
    scenario_id: str
    tenant_id: uuid.UUID
    alerts: list[FiredAlert]
    incidents: list[FoundIncident]

    @property
    def rules(self) -> set[str]:
        return {a.rule_id for a in self.alerts}


def _checkpoint(t: datetime) -> datetime:
    step = CHECKPOINT.total_seconds()
    return datetime.fromtimestamp((t.timestamp() // step + 1) * step, tz=t.tzinfo)


def _process(session: Session, now: datetime, triager: Triager | None = None) -> None:
    while normalize_pending(session, now).raw:
        pass
    run_detection(session, now)
    enrich_alerts(session, now)
    group_alerts(session, now)
    triage_incidents(session, now, triager)


def replay(
    session: Session,
    scenario: Scenario,
    *,
    slug_prefix: str = "eval",
    triager: Triager | None = None,
    rule_overrides: Mapping[str, Mapping[str, Any]] | None = None,
) -> ReplayResult:
    """Run one scenario in a fresh tenant. Caller decides whether to commit or roll back."""
    tenant = TenantStore(session).create(
        name=f"eval {scenario.id}", slug=f"{slug_prefix}-{uuid.uuid4().hex[:12]}"
    )
    settings = SettingRepository(session, tenant.id)
    config: dict[str, Any] = dict(scenario.tenant_config)
    if rule_overrides:  # eval experiments: per-rule settings on top of the scenario's own
        rules: dict[str, Any] = dict(config.get("rules") or {})
        for rule_id, override in rule_overrides.items():
            rules[rule_id] = {**(rules.get(rule_id) or {}), **override}
        config["rules"] = rules
    for key, value in config.items():
        settings.set_value(key, value)
    servers: dict[str, Server] = {}
    enrolled = scenario.start - timedelta(days=60)
    for name in scenario.servers:
        server = add_server(session, tenant.id, name=name, actor=ACTOR)
        session.execute(
            update(Server)
            .where(Server.id == server.id)
            .values(status=ServerStatus.ACTIVE, enrolled_at=enrolled),
            execution_options={TENANT_OPTION: tenant.id},
        )
        servers[name] = server

    checkpoints: set[datetime] = set()
    pending: list[ReceivedMessage] = []
    last = scenario.start

    def run_due(until: datetime) -> None:
        nonlocal pending
        due = sorted(c for c in checkpoints if c <= until)
        if not due:
            return
        store_batch(session, pending)
        pending = []
        for c in due:
            _process(session, c, triager)
            checkpoints.discard(c)

    for ev in scenario.events:
        at = scenario.start + timedelta(seconds=ev.offset_s)
        last = max(last, at)
        run_due(at)  # the worker ran on schedule before this arrived
        if ev.action == "silence_check":
            store_batch(session, pending)
            pending = []
            mark_silent_servers(session, at)
            checkpoints.add(_checkpoint(at))
            continue
        if ev.line is None:  # validated by the schema; keeps the type checker honest
            continue
        received = at + RECEIVE_DELAY
        pending.append(
            ReceivedMessage(
                tenant_id=tenant.id,
                server_id=servers[ev.server].id,
                connection_id="eval",
                received_at=received,
                raw=ev.line,
                truncated=False,
                original_size=len(ev.line),
                parsed=parse_syslog(ev.line, received_at=received),
            )
        )
        checkpoints.add(_checkpoint(received))
    store_batch(session, pending)
    for c in sorted(checkpoints):
        _process(session, c, triager)
    _process(session, _checkpoint(last) + CHECKPOINT, triager)

    opt = {TENANT_OPTION: tenant.id}
    alerts = session.scalars(
        select(Alert).order_by(Alert.first_seen, Alert.id), execution_options=opt
    ).all()
    incidents = session.scalars(
        select(Incident).order_by(Incident.first_seen), execution_options=opt
    ).all()
    return ReplayResult(
        scenario_id=scenario.id,
        tenant_id=tenant.id,
        alerts=[FiredAlert(a.rule_id, a.severity, a.title) for a in alerts],
        incidents=[
            FoundIncident(
                frozenset(i.entities.get("rules", [])), i.severity, tuple(i.stages), i.title
            )
            for i in incidents
        ],
    )
