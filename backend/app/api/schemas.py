"""API request and response models. Responses list their fields explicitly: no ORM
object is ever serialized as a whole, so new columns (keys, hashes) cannot leak."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.api.guards import contains_nul
from app.detect.feedback import Verdict
from app.models import (
    ActionProposal,
    ActionRun,
    Alert,
    AuditEntry,
    Incident,
    IncidentStatus,
    Server,
    User,
)
from app.queries import Page
from app.respond.actions import ACTIONS


class Strict(BaseModel):
    """Base of every request body: unknown fields and NUL characters are refused."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _no_nul(cls, data: Any) -> Any:
        if contains_nul(data):
            raise ValueError("NUL characters are not allowed")
        return data


class PageOut[T](BaseModel):
    items: list[T]
    total: int
    limit: int
    offset: int


def page_out(p: Page[Any], convert: Any) -> dict[str, Any]:
    return {"items": [convert(x) for x in p.items], "total": p.total, "limit": p.limit,
            "offset": p.offset}  # fmt: skip


# --- auth ------------------------------------------------------------------------------------
class LoginIn(Strict):
    tenant: str = Field(min_length=1, max_length=64)
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=1024)
    totp: str | None = Field(default=None, max_length=16)


class UserOut(BaseModel):
    id: uuid.UUID
    email: str
    display_name: str | None
    role: str
    tenant_id: uuid.UUID
    totp_enabled: bool
    last_login_at: datetime | None

    @classmethod
    def of(cls, u: User) -> UserOut:
        return cls(id=u.id, email=u.email, display_name=u.display_name, role=u.role.value,
                   tenant_id=u.tenant_id, totp_enabled=u.totp_enabled,
                   last_login_at=u.last_login_at)  # fmt: skip


class SessionOut(BaseModel):
    user: UserOut
    csrf_token: str
    expires_at: datetime
    idle_minutes: int


# --- tenant and servers ------------------------------------------------------------------------
class ServerOut(BaseModel):
    id: uuid.UUID
    name: str
    status: str
    hostname: str | None
    os: str | None
    last_seen_at: datetime | None
    cert_not_after: datetime | None
    role: str | None
    criticality: str
    ssh_host: str | None
    ssh_host_key_pinned: bool

    @classmethod
    def of(cls, s: Server) -> ServerOut:
        return cls(id=s.id, name=s.name, status=s.status.value, hostname=s.reported_hostname,
                   os=s.reported_os, last_seen_at=s.last_seen_at, cert_not_after=s.cert_not_after,
                   role=s.role, criticality=s.criticality, ssh_host=s.ssh_host,
                   ssh_host_key_pinned=bool(s.ssh_host_key))  # fmt: skip


class TenantOut(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    response_enabled: bool
    dry_run: bool
    servers: list[ServerOut]


# --- incidents and alerts ----------------------------------------------------------------------
class AlertOut(BaseModel):
    id: int
    rule_id: str
    severity: str
    status: str
    title: str
    server_id: uuid.UUID | None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    entities: dict[str, Any]
    enrichment: dict[str, Any]
    incident_id: uuid.UUID | None

    @classmethod
    def of(cls, a: Alert) -> AlertOut:
        return cls(id=a.id, rule_id=a.rule_id, severity=a.severity.value, status=a.status.value,
                   title=a.title, server_id=a.server_id, first_seen=a.first_seen,
                   last_seen=a.last_seen, event_count=a.event_count, entities=a.entities,
                   enrichment=a.enrichment or {}, incident_id=a.incident_id)  # fmt: skip


class IncidentOut(BaseModel):
    id: uuid.UUID
    title: str
    severity: str
    base_severity: str
    status: str
    stages: list[str]
    first_seen: datetime
    last_seen: datetime
    alert_count: int
    entities: dict[str, Any]
    triage: dict[str, Any] | None
    feedback: dict[str, Any] | None

    @classmethod
    def of(cls, i: Incident) -> IncidentOut:
        return cls(id=i.id, title=i.title, severity=i.severity.value,
                   base_severity=i.base_severity.value, status=i.status.value, stages=i.stages,
                   first_seen=i.first_seen, last_seen=i.last_seen, alert_count=i.alert_count,
                   entities=i.entities, triage=i.triage, feedback=i.feedback)  # fmt: skip


class ProposalOut(BaseModel):
    id: uuid.UUID
    incident_id: uuid.UUID
    server_id: uuid.UUID
    action: str
    params: dict[str, Any]
    playbook: str | None
    reason: str
    source: str
    status: str
    decision: dict[str, Any] | None
    needs_confirmation: bool
    needs_second: bool
    expires_at: datetime
    first_approver_id: uuid.UUID | None
    approver_id: uuid.UUID | None
    approved_at: datetime | None
    rejected_by_id: uuid.UUID | None
    note: str | None
    run_id: uuid.UUID | None
    undo_run_id: uuid.UUID | None
    created_at: datetime
    # From the action catalogue, for risk labels in the UI.
    title: str
    risk: str
    irreversible: bool
    undoable: bool

    @classmethod
    def of(cls, p: ActionProposal) -> ProposalOut:
        spec = ACTIONS.get(p.action)
        return cls(id=p.id, incident_id=p.incident_id, server_id=p.server_id, action=p.action,
                   params=p.params, playbook=p.playbook, reason=p.reason, source=p.source,
                   status=p.status.value, decision=p.decision,
                   needs_confirmation=p.needs_confirmation, needs_second=p.needs_second,
                   expires_at=p.expires_at, first_approver_id=p.first_approver_id,
                   approver_id=p.approver_id, approved_at=p.approved_at,
                   rejected_by_id=p.rejected_by_id, note=p.note, run_id=p.run_id,
                   undo_run_id=p.undo_run_id, created_at=p.created_at,
                   title=spec.title if spec else p.action,
                   risk=spec.risk.value if spec else "high",
                   irreversible=spec.irreversible if spec else True,
                   undoable=bool(spec and spec.undo))  # fmt: skip


class RunOut(BaseModel):
    id: uuid.UUID
    action: str
    params: dict[str, Any]
    status: str
    dry_run: bool
    attempts: int
    error: str | None
    result: dict[str, Any] | None
    started_at: datetime | None
    finished_at: datetime | None
    undo_of: uuid.UUID | None

    @classmethod
    def of(cls, r: ActionRun) -> RunOut:
        return cls(id=r.id, action=r.action, params=r.params, status=r.status.value,
                   dry_run=r.dry_run, attempts=r.attempts, error=r.error, result=r.result,
                   started_at=r.started_at, finished_at=r.finished_at,
                   undo_of=r.undo_of)  # fmt: skip


class IncidentDetailOut(BaseModel):
    incident: IncidentOut
    alerts: list[AlertOut]
    proposals: list[ProposalOut]


class StatusIn(Strict):
    status: IncidentStatus
    note: str = Field(default="", max_length=500)


class FeedbackIn(Strict):
    verdict: Verdict
    note: str = Field(default="", max_length=500)


class DecisionIn(Strict):
    confirm: bool = False
    note: str | None = Field(default=None, max_length=500)
    execute: bool = False  # approve only: run right after the approval


class ProposalResultOut(BaseModel):
    proposal: ProposalOut
    runs: list[RunOut]


# --- audit and settings ------------------------------------------------------------------------
class AuditOut(BaseModel):
    seq: int
    timestamp: datetime
    actor_type: str
    actor_id: str | None
    event_type: str
    target: str | None
    payload: Any

    @classmethod
    def of(cls, e: AuditEntry) -> AuditOut:
        return cls(seq=e.seq, timestamp=e.timestamp, actor_type=e.actor_type.value,
                   actor_id=e.actor_id, event_type=e.event_type, target=e.target,
                   payload=e.payload)  # fmt: skip


class RateLimitsIn(Strict):
    per_hour: int | None = None
    per_server_per_hour: int | None = None
    isolate_per_hour: int | None = None


class ResponseSettingsIn(Strict):
    enabled: bool | None = None
    dry_run: bool | None = None
    protected_networks: list[str] | None = Field(default=None, max_length=100)
    soc_networks: list[str] | None = Field(default=None, max_length=100)
    rate_limits: RateLimitsIn | None = None
    proposal_ttl_minutes: int | None = None
    execute_within_minutes: int | None = None
    second_approval: bool | None = None


class OkOut(BaseModel):
    ok: Literal[True] = True
