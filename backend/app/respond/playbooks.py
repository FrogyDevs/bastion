"""Playbook catalog (ids and plain-language intent).

WP-16 only names the playbooks so triage can suggest one. WP-18 attaches the
response actions, preconditions and undo steps. The ids are part of the eval
dataset labels (`app/evalset/schema.py`); a test keeps both lists equal.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Playbook:
    id: str
    title: str
    intent: str


PLAYBOOKS: dict[str, Playbook] = {
    p.id: p
    for p in (
        Playbook("account_takeover", "Contain a taken-over account",
                 "Block the source address, end the account's sessions and lock it."),
        Playbook("contain_execution", "Contain malicious execution",
                 "Stop the process, block its network peer and isolate what it started."),
        Playbook("remove_persistence", "Remove persistence",
                 "Disable the new cron job, unit or file after review."),
        Playbook("remove_ssh_key", "Remove an SSH key",
                 "Remove the unknown key from authorized_keys and end its sessions."),
        Playbook("lock_user", "Lock an account",
                 "Lock the new or changed account until an admin reviews it."),
        Playbook("block_ip", "Block a source address",
                 "Block the attacking address on the affected servers."),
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
