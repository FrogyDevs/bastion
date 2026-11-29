"""The Triager protocol (AI extension point) and how the worker picks one."""

from __future__ import annotations

import logging
from typing import Protocol

from app.models import Incident
from app.triage.evidence import EvidenceBundle
from app.triage.schema import TriageResult

log = logging.getLogger(__name__)


class Triager(Protocol):
    name: str
    version: str

    def triage(self, incident: Incident, evidence: EvidenceBundle) -> TriageResult:
        """Rate and explain one incident. Must be deterministic for the same input,
        must not touch the database or the network, and must never act."""
        ...


def get_triager(ai_enabled: bool = False) -> Triager:
    """v1 always uses the rule-based triager. AI_ENABLED is read but not supported yet."""
    from app.triage.rules import RuleBasedTriager

    if ai_enabled:
        log.warning("AI_ENABLED is set, but v1 has no AI triager; using rules")
    return RuleBasedTriager()
