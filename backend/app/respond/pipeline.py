"""Worker step: turn a triaged incident's playbook into proposed actions (WP-18).

Runs right after triage. Each proposed action is evaluated by the policy engine
in the "propose" phase (audited) and stored with its decision on the incident,
so the approver sees what would be allowed and why. Nothing runs here.
"""

from __future__ import annotations

from typing import Any

from app.audit import Actor
from app.models import Incident
from app.respond.plan import PlaybookPlanner, ProposedAction
from app.respond.policy import Decision, PolicyEngine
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


def plan_actions(
    engine: PolicyEngine, incident: Incident, playbook: str | None, *, actor: Actor = PROPOSAL_ACTOR
) -> list[tuple[ProposedAction, Decision]]:
    if playbook is None:
        return []
    rows = engine.alert_rows(incident)
    proposal = Proposal(playbook, "", voters(playbook, rows))
    return [
        (pa, engine.evaluate(incident, pa, phase="propose", actor=actor))
        for pa in PlaybookPlanner().plan(proposal, engine.targets(incident))
    ]


def as_dicts(planned: list[tuple[ProposedAction, Decision]]) -> list[dict[str, Any]]:
    """The plan as stored on the incident (shown with the incident)."""
    return [{**pa.public(), "decision": d.public()} for pa, d in planned]


def propose(
    engine: PolicyEngine, incident: Incident, playbook: str | None, *, actor: Actor = PROPOSAL_ACTOR
) -> list[dict[str, Any]]:
    return as_dicts(plan_actions(engine, incident, playbook, actor=actor))
