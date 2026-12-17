"""Analyst feedback on incidents: true or false positive (WP-21).

Stored on the incident and audited; later used to grow the eval dataset. It does
not change the incident's status (that is a separate, explicit decision).
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.tenancy import TENANT_OPTION
from app.detect.base import Severity
from app.detect.incidents import IncidentNotFoundError
from app.models import Incident
from app.respond.playbooks import PLAYBOOKS

MAX_NOTE = 500


class Verdict(enum.StrEnum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"


def set_feedback(session: Session, tenant_id: uuid.UUID, incident_id: uuid.UUID,
                 verdict: Verdict, *, actor: Actor, note: str = "",
                 severity: Severity | None = None, playbook: str | None = None,
                 now: datetime) -> Incident:  # fmt: skip
    incident = session.scalars(
        select(Incident).where(Incident.id == incident_id, Incident.tenant_id == tenant_id),
        execution_options={TENANT_OPTION: tenant_id},
    ).one_or_none()
    if incident is None:
        raise IncidentNotFoundError(str(incident_id))
    clean = "".join(ch if ch.isprintable() else " " for ch in note).strip()[:MAX_NOTE]
    if playbook is not None and playbook not in PLAYBOOKS:
        raise ValueError("unknown playbook")
    previous = (incident.feedback or {}).get("verdict")
    feedback: dict[str, str | None] = {"verdict": verdict.value, "note": clean, "by": actor.id,
                                       "at": now.isoformat()}  # fmt: skip
    # The analyst's view of what this incident should have been (eval labels, WP-23).
    if verdict == Verdict.TRUE_POSITIVE and severity is not None:
        feedback["severity"] = severity.value
    if verdict == Verdict.TRUE_POSITIVE and playbook is not None:
        feedback["playbook"] = playbook
    incident.feedback = feedback
    payload = {k: v for k, v in feedback.items() if k not in ("by", "at")}
    record(session, tenant_id, actor=actor, event_type=EventType.INCIDENT_FEEDBACK,
           target=f"incident:{incident.id}", payload={**payload, "previous": previous})  # fmt: skip
    session.flush()
    return incident
