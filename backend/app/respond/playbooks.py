"""Playbook catalog: ids, plain-language intent and ordered response steps.

The ids are part of the eval dataset labels (`app/evalset/schema.py`); a test
keeps both lists equal. Steps name actions from `app/respond/actions.py`; a
step is only proposed when the incident contains a target for it.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Playbook:
    id: str
    title: str
    intent: str
    steps: tuple[str, ...] = ()


PLAYBOOKS: dict[str, Playbook] = {
    p.id: p
    for p in (
        Playbook("account_takeover", "Contain a taken-over account",
                 "Block the source address, lock the account and end its sessions.",
                 ("block_ip", "lock_user", "kill_sessions")),
        Playbook("contain_execution", "Contain malicious execution",
                 "Lock the account, end its sessions and, if needed, isolate the server.",
                 ("lock_user", "kill_sessions", "isolate_server")),
        Playbook("remove_persistence", "Remove persistence",
                 "Quarantine the new cron file or stop and mask the new service.",
                 ("disable_cron", "disable_unit")),
        Playbook("remove_ssh_key", "Remove an SSH key",
                 "Remove the unknown key from authorized_keys and end its sessions.",
                 ("remove_ssh_key", "kill_sessions")),
        Playbook("lock_user", "Lock an account",
                 "Lock the new or changed account and end its sessions until an admin reviews it.",
                 ("lock_user", "kill_sessions")),
        Playbook("block_ip", "Block a source address",
                 "Block the attacking address on the affected servers.",
                 ("block_ip",)),
        Playbook("investigate", "Investigate",
                 "No automatic action fits; review the evidence and decide."),
    )
}  # fmt: skip

# When an incident's alerts suggest several playbooks, the most decisive wins.
PRIORITY: tuple[str, ...] = (
    "account_takeover",
    "contain_execution",
    "remove_persistence",
    "remove_ssh_key",
    "lock_user",
    "block_ip",
    "investigate",
)
