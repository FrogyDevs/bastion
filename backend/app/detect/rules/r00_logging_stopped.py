"""R00 (demo): the system logger stopped on a server.

Proves the pipeline end to end (WP-09). WP-12 folds it into rule 10 (defense
evasion), which also covers auditd, truncated logs and silent servers.
"""

from __future__ import annotations

from collections.abc import Sequence

from app.detect.base import AlertDraft, EventView, Rule, RuleContext, Severity


class LoggingStopped(Rule):
    id = "R00"
    name = "Logging stopped"
    description = (
        "rsyslog stopped on a monitored server. Attackers stop logging to hide what they "
        "do next; it also happens during normal package upgrades and reboots."
    )
    mitre = ("T1562.001",)  # Impair Defenses: Disable or Modify Tools
    default_severity = Severity.MEDIUM
    event_types = frozenset({"logging_stopped"})

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        return [
            AlertDraft(
                dedup_key=f"event:{e.id}",
                title="rsyslog stopped",
                first_seen=e.time,
                last_seen=e.time,
                entities={"servers": [str(e.server_id)]},
                evidence=[e.id],
                server_id=e.server_id,
            )
            for e in events
        ]
