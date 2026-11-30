# Response: actions, playbooks and the policy engine (WP-18)

Bastion proposes, a human approves, Bastion executes. This document covers
what may be proposed and how the policy engine decides. Running actions on
servers is in [executor.md](executor.md) (WP-19); approval is in [approvals.md](approvals.md) (WP-20).

```
triage ─▶ playbook ─▶ PlaybookPlanner ─▶ proposed actions ─▶ PolicyEngine (propose) ─▶ action_proposals
                                                                   │
                approval (WP-20) ─▶ PolicyEngine.authorize (execute) ─▶ AllowedAction ─▶ executor (WP-19)
```

## Action catalog (`app/respond/actions.py`)

| Action | Target | Risk | Way back | Confirmation |
|--------|--------|------|----------|--------------|
| `block_ip` | address | low | `unblock_ip` | no |
| `lock_user` | account | medium | `unlock_user` | no |
| `kill_sessions` | account | medium | none (irreversible) | yes |
| `remove_ssh_key` | account + key fingerprint | medium | `restore_ssh_key` | no |
| `disable_cron` | `/etc/cron.d/<name>` or a user crontab | medium | `restore_cron` | no |
| `disable_unit` | `.service` / `.timer` unit | medium | `restore_unit` | no |
| `isolate_server` | server | high | `release_server` | yes |

There is no file deletion, no process kill by PID and no package removal.
Parameters are validated by strict schemas: Linux user names, single IP
addresses, OpenSSH SHA256 fingerprints, unit names and two fixed cron
locations. Anything else, including shell metacharacters, paths with `..`, or
values starting with `-`, is rejected. The exact commands each action runs on
the server are in [permissions.md](permissions.md).

## Playbooks (`app/respond/playbooks.py`)

| Playbook | Steps, in order |
|----------|-----------------|
| account_takeover | block_ip, lock_user, kill_sessions |
| contain_execution | lock_user, kill_sessions, isolate_server |
| remove_persistence | disable_cron, disable_unit |
| remove_ssh_key | remove_ssh_key, kill_sessions |
| lock_user | lock_user, kill_sessions |
| block_ip | block_ip |
| investigate | none |

The planner fills each step with targets from the alerts that chose the
playbook, one action per target and server, at most 20 per incident. A step
without a target is left out. R01's tried user names never become targets.

## Policy engine (`app/respond/policy.py`)

Every proposed action is evaluated twice: when it is proposed (the result is
stored with the proposal and shown to the approver) and right before it runs.
Every decision is written to the audit log as `policy.decision`, with its
reason codes. All failing checks are recorded, and the first one is the
reason shown.

| Check | Denies when |
|-------|-------------|
| `unknown_action` | the action is not in the catalog |
| `invalid_params` | the parameters fail the schema |
| `server_not_in_incident` | the server is not in the incident (or belongs to another tenant) |
| `server_inactive` | the server is pending or revoked (shown as e.g. "not active (revoked)") |
| `target_not_in_incident` | the user, address, key, file or unit does not appear in the incident's alerts *on that server* |
| `protected_account` | the account is root, bastion or on the tenant's protected list |
| `protected_address` | blocking loopback, link-local, multicast, or an address in the tenant's protected or SOC networks or the server's admin networks |
| `isolation_unsafe` | isolating while no SOC networks are configured (isolation would cut Bastion off) |
| `response_disabled` | response is off for the tenant (the default) |
| `incident_closed` | executing on a resolved or false-positive incident (undo actions are still allowed) |
| `confirmation_required` | executing an irreversible or high-risk action without explicit confirmation |
| `rate_limited` | more than the hourly limit of executed actions per tenant (10), per server (5) or isolations (1). Undo actions are exempt and do not count: restoring access is never blocked by a limit meant to stop runaway containment |

Rate limits count non-dry-run, allowed execute-phase decisions in the audit
log over the last hour.

Only `PolicyEngine.authorize` can create an `AllowedAction`, the one object
the executor accepts. Building one anywhere else raises `PolicyBypassError`,
and a test checks that no other module constructs one.

## Tenant settings

```
python -m app.cli tenant response --tenant <slug>                       # show
python -m app.cli tenant response --tenant <slug> --enable --soc-networks 192.0.2.0/28
python -m app.cli tenant response --tenant <slug> --dry-run off          # really run (WP-19)
python -m app.cli tenant response --tenant <slug> --protected-networks 198.51.100.0/24
python -m app.cli tenant protected --tenant <slug> --add backup-admin
```

Response is off by default. Switching it on keeps dry-run on: approved
actions are logged but not run, until dry-run is switched off too. A setting
that can't be read falls back to "off". Every change is audited.

## AI extension point

A future model may only choose a playbook (`ProposalProvider`) or propose
actions from this catalog as schema-validated JSON (`ProposedAction`, with
`source="llm"`). Its proposals go through the same policy engine and the same
human approval. It never calls the executor.
