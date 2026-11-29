"""Worker step: turn a triaged incident's playbook into proposed actions (WP-18).

Runs right after triage. Each proposed action is evaluated by the policy engine
in the "propose" phase (audited) and stored with its decision on the incident,
so the approver sees what would be allowed and why. Nothing runs here.
"""

from __future__ import annotations

from typing import Any

from app.audit import Actor
from app.models import Incident
from app.respond.plan import PlaybookPlanner
from app.respond.policy import PolicyEngine
from app.respond.proposals import RULE_PLAYBOOK, Proposal

PROPOSAL_ACTOR = Actor.system("response")


def voters(playbook: str, rows: list[tuple[str, dict[str, Any], Any, int]]) -> tuple[str, ...]:
    """The incident's rules whose alerts point to `playbook`; all rules if none do
    (a triager, later a model, may pick a playbook no single rule maps to)."""
    picked, every = set(), set()
    for rule_id, entities, _server, _alert in rows:
        every.add(rule_id)
        m = RULE_PLAYBOOK.get(rule_id)
        if m is not None and (m if isinstance(m, str) else m(entities)) == playbook:
            picked.add(rule_id)
    return tuple(sorted(picked or every))


def propose(
    engine: PolicyEngine, incident: Incident, playbook: str | None, *, actor: Actor = PROPOSAL_ACTOR
) -> list[dict[str, Any]]:
    if playbook is None:
        return []
    rows = engine.alert_rows(incident)
    proposal = Proposal(playbook, "", voters(playbook, rows))
    out = []
    for pa in PlaybookPlanner().plan(proposal, engine.targets(incident)):
        decision = engine.evaluate(incident, pa, phase="propose", actor=actor)
        out.append({**pa.public(), "decision": decision.public()})
    return out
