"""Worker step: triage new or changed incidents (after grouping), then propose actions."""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.tenancy import TENANT_OPTION, UNSCOPED_OPTION
from app.models import Incident
from app.respond.approvals import sync_proposals
from app.respond.pipeline import PROPOSAL_ACTOR, as_dicts, plan_actions
from app.respond.policy import PolicyEngine
from app.triage.base import Triager, get_triager
from app.triage.evidence import build_evidence

log = logging.getLogger(__name__)
BATCH = 200
TRIAGE_ACTOR = Actor.system("triage")


@dataclass
class TriageStats:
    triaged: int = 0
    failed: int = 0


def triage_tenant(
    session: Session, tenant_id: uuid.UUID, now: datetime, triager: Triager
) -> TriageStats:
    stats = TriageStats()
    engine = PolicyEngine(session, tenant_id)
    incidents = session.scalars(
        select(Incident)
        .where(Incident.triaged_at.is_(None))
        .order_by(Incident.last_seen)
        .limit(BATCH)
        .with_for_update(skip_locked=True),
        execution_options={TENANT_OPTION: tenant_id},
    ).all()
    for incident in incidents:
        try:
            with session.begin_nested():
                evidence = build_evidence(session, tenant_id, incident)
                result = triager.triage(incident, evidence)
                previous = (incident.triage or {}).get("severity")
                incident.triage = result.model_dump(mode="json")
                incident.triaged_at = now
                planned = plan_actions(engine, incident, result.suggested_playbook)
                incident.proposals = as_dicts(planned)
                sync_proposals(session, tenant_id, incident, planned, now, actor=PROPOSAL_ACTOR)
                record(
                    session,
                    tenant_id,
                    actor=TRIAGE_ACTOR,
                    event_type=EventType.INCIDENT_TRIAGED,
                    target=f"incident:{incident.id}",
                    payload={
                        "triager": result.triager,
                        "source": result.source,
                        "severity": result.severity.value,
                        "previous_severity": previous,
                        "playbook": result.suggested_playbook,
                        "alerts": incident.alert_count,
                    },
                )
            stats.triaged += 1
        except Exception:
            # Never block the pipeline; log ids only (never content).
            stats.failed += 1
            # Not retried every run: again when the incident changes (grouping clears it).
            incident.triaged_at = now
            log.exception("triage failed", extra={"incident_id": str(incident.id)})
    return stats


def triage_incidents(
    session: Session, now: datetime, triager: Triager | None = None
) -> TriageStats:
    """Triage pending incidents of every tenant. Caller commits."""
    triager = triager or get_triager()
    tenants = session.scalars(
        select(Incident.tenant_id).where(Incident.triaged_at.is_(None)).distinct(),
        execution_options={UNSCOPED_OPTION: True},  # which tenants have work, nothing else
    ).all()
    total = TriageStats()
    for tid in tenants:
        s = triage_tenant(session, tid, now, triager)
        total.triaged += s.triaged
        total.failed += s.failed
    return total
