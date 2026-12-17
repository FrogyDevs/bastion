"""Incidents, alerts and analyst feedback. Viewers read; admins change."""

from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Query

from app import queries
from app.api.deps import Admin, Auth, DbSession, actor, now
from app.api.schemas import (
    AlertOut,
    FeedbackIn,
    IncidentDetailOut,
    IncidentOut,
    PageOut,
    ProposalOut,
    StatusIn,
    page_out,
)
from app.detect.base import Severity
from app.detect.feedback import set_feedback
from app.detect.incidents import change_status, incident_with_alerts
from app.models import IncidentStatus
from app.respond.approvals import list_proposals
from app.triage.evidence import EvidenceBundle, build_evidence

router = APIRouter(tags=["incidents"])
Limit = Annotated[int, Query(ge=1, le=queries.MAX_LIMIT)]
Offset = Annotated[int, Query(ge=0, le=1_000_000)]


IncidentSort = Literal["last_seen", "first_seen", "severity", "alerts"]


@router.get("/incidents", response_model=PageOut[IncidentOut])
def list_incidents(auth: Auth, session: DbSession,
                   status: Annotated[list[IncidentStatus] | None, Query()] = None,
                   severity: Annotated[list[Severity] | None, Query()] = None,
                   user: Annotated[str | None, Query(max_length=256)] = None,
                   sort: IncidentSort = "last_seen",
                   limit: Limit = 50, offset: Offset = 0) -> dict[str, object]:  # fmt: skip
    p = queries.incidents(session, auth.user.tenant_id, statuses=status, severities=severity,
                          user=user, sort=sort, limit=limit, offset=offset)  # fmt: skip
    return page_out(p, IncidentOut.of)


@router.get("/incidents/{incident_id}", response_model=IncidentDetailOut)
def get_incident(incident_id: uuid.UUID, auth: Auth, session: DbSession) -> IncidentDetailOut:
    tenant_id = auth.user.tenant_id
    incident, alerts = incident_with_alerts(session, tenant_id, incident_id)
    proposals = list_proposals(session, tenant_id, incident_id=incident.id, limit=200)
    return IncidentDetailOut(incident=IncidentOut.of(incident),
                             alerts=[AlertOut.of(a) for a in alerts[:500]],
                             proposals=[ProposalOut.of(p) for p in proposals])  # fmt: skip


@router.post("/incidents/{incident_id}/status", response_model=IncidentOut)
def set_status(incident_id: uuid.UUID, body: StatusIn, auth: Admin,
               session: DbSession) -> IncidentOut:  # fmt: skip
    incident = change_status(session, auth.user.tenant_id, incident_id, body.status,
                             actor=actor(auth), note=body.note)  # fmt: skip
    return IncidentOut.of(incident)


@router.post("/incidents/{incident_id}/feedback", response_model=IncidentOut)
def feedback(incident_id: uuid.UUID, body: FeedbackIn, auth: Admin,
             session: DbSession) -> IncidentOut:  # fmt: skip
    incident = set_feedback(session, auth.user.tenant_id, incident_id, body.verdict,
                            actor=actor(auth), note=body.note, severity=body.severity,
                            playbook=body.playbook, now=now())  # fmt: skip
    return IncidentOut.of(incident)


@router.get("/alerts", response_model=PageOut[AlertOut])
def list_alerts(auth: Auth, session: DbSession, incident_id: uuid.UUID | None = None,
                limit: Limit = 50, offset: Offset = 0) -> dict[str, object]:  # fmt: skip
    p = queries.alerts(session, auth.user.tenant_id, incident_id=incident_id, limit=limit,
                       offset=offset)  # fmt: skip
    return page_out(p, AlertOut.of)


@router.get("/incidents/{incident_id}/evidence", response_model=EvidenceBundle)
def evidence(incident_id: uuid.UUID, auth: Auth, session: DbSession) -> EvidenceBundle:
    """The redacted, size-limited evidence bundle (the same one triage uses)."""
    incident, _ = incident_with_alerts(session, auth.user.tenant_id, incident_id)
    return build_evidence(session, auth.user.tenant_id, incident)
