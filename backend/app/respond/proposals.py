"""ProposalProvider: which playbook fits an incident (AI extension point).

v1 maps rules to playbooks in code (`RulePlaybookMapper`). A later LLM
provider may only choose among `PLAYBOOKS`; its choice, like this one, is a
suggestion that still passes the policy engine and needs human approval.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from app.respond.playbooks import PRIORITY


@dataclass(frozen=True)
class AlertFacts:
    """What a provider may look at: the rule and the alert's structured entities."""

    rule_id: str
    entities: Mapping[str, Any]


@dataclass(frozen=True)
class Proposal:
    playbook: str
    reason: str  # one plain sentence, templated
    rule_ids: tuple[str, ...]  # the alerts that led to it


class ProposalProvider(Protocol):
    name: str
    version: str

    def propose(self, alerts: Sequence[AlertFacts]) -> Proposal | None: ...


def _r06(e: Mapping[str, Any]) -> str:
    return "investigate" if e.get("file") else "lock_user"  # sudoers file vs group member


CONTAIN_KINDS = {"not_allowed", "not_in_sudoers"}  # R08 kinds that point to a foothold


def _r08(e: Mapping[str, Any]) -> str:
    return "contain_execution" if e.get("kind") in CONTAIN_KINDS else "investigate"


RULE_PLAYBOOK: dict[str, str | Callable[[Mapping[str, Any]], str]] = {
    "R01": "block_ip",
    "R02": "account_takeover",
    "R03": "account_takeover",
    "R04": "investigate",
    "R05": "lock_user",
    "R06": _r06,
    "R07": "remove_ssh_key",
    "R08": _r08,
    "R09": "remove_persistence",
    "R10": "investigate",
    "R11": "investigate",
    "R12": "contain_execution",
}

REASONS = {
    "account_takeover": "a login succeeded in a way that points to a taken-over account",
    "contain_execution": "a command typical of an attacker ran on the server",
    "remove_persistence": "something was set up to run again later",
    "remove_ssh_key": "an SSH key that was never seen before was used or added",
    "lock_user": "an account was created or given admin rights",
    "block_ip": "one address keeps trying to log in",
    "investigate": "no automatic response fits these findings",
}


class RulePlaybookMapper:
    name = "rules"
    version = "1"

    def propose(self, alerts: Sequence[AlertFacts]) -> Proposal | None:
        votes: dict[str, list[str]] = {}
        for a in alerts:
            target = RULE_PLAYBOOK.get(a.rule_id)
            if target is None:
                continue
            pb = target if isinstance(target, str) else target(a.entities)
            votes.setdefault(pb, []).append(a.rule_id)
        for pb in PRIORITY:
            if pb in votes:
                return Proposal(pb, REASONS[pb], tuple(sorted(set(votes[pb]))))
        return None
