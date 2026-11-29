"""From a chosen playbook to concrete, still unapproved actions (WP-18).

`PlaybookPlanner` expands the playbook's fixed steps with targets taken from
the alerts that chose it. The result is only a proposal: each action is then
evaluated by the policy engine, and nothing runs without approval (WP-20).
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from app.respond.actions import ACTIONS, TargetKind
from app.respond.playbooks import PLAYBOOKS
from app.respond.proposals import Proposal
from app.respond.targets import Target

MAX_ACTIONS = 20


@dataclass(frozen=True)
class ProposedAction:
    action: str
    params: dict[str, Any]
    server_id: uuid.UUID
    playbook: str | None = None
    alert_id: int | None = None
    reason: str = ""
    source: str = "rules"  # who proposed it: "rules", later "llm", or "user"
    meta: dict[str, Any] = field(default_factory=dict)

    def key(self) -> tuple[str, str, tuple[tuple[str, str], ...]]:
        return (
            self.action,
            str(self.server_id),
            tuple(sorted((k, str(v)) for k, v in self.params.items())),
        )

    def public(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "params": dict(self.params),
            "server_id": str(self.server_id),
            "playbook": self.playbook,
            "alert_id": self.alert_id,
            "reason": self.reason,
            "source": self.source,
        }


def params_for(kind: TargetKind, value: tuple[str, ...]) -> dict[str, Any]:
    match kind:
        case "ip":
            return {"ip": value[0]}
        case "user":
            return {"user": value[0]}
        case "ssh_key":
            return {"user": value[0], "fingerprint": value[1]}
        case "cron_file":
            return {"file": value[0]}
        case "unit":
            return {"unit": value[0]}
        case "server":
            return {}


class PlaybookPlanner:
    name = "playbooks"
    version = "1"

    def plan(self, proposal: Proposal | None, targets: Sequence[Target]) -> list[ProposedAction]:
        if proposal is None:
            return []
        playbook = PLAYBOOKS[proposal.playbook]
        voters = set(proposal.rule_ids)
        mine = [t for t in targets if t.rule_id in voters]
        out: dict[tuple[str, str, tuple[tuple[str, str], ...]], ProposedAction] = {}
        for step in playbook.steps:
            spec = ACTIONS[step]
            for t in mine:
                if t.kind != spec.target:
                    continue
                pa = ProposedAction(
                    action=step,
                    params=params_for(t.kind, t.value),
                    server_id=t.server_id,
                    playbook=playbook.id,
                    alert_id=t.alert_id,
                    reason=f"{playbook.title}: {spec.title.lower()}",
                )
                out.setdefault(pa.key(), pa)
                if len(out) >= MAX_ACTIONS:
                    return list(out.values())
        return list(out.values())
