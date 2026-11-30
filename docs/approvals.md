# Approval workflow (WP-20)

Bastion proposes, a person approves, Bastion executes. This is the state
machine in between. Code: `backend/app/respond/approvals.py`, table
`action_proposals` (migration 0012).

```
proposed ──▶ pending_second ──▶ approved ──▶ executing ──▶ done ──▶ undone
   │               │               │              │
   │               │               │              └──▶ failed ──▶ executing (retry)
   ├─▶ superseded  ├─▶ rejected    ├─▶ rejected
   ├─▶ rejected    └─▶ expired     ├─▶ expired          failed ──▶ expired
   └─▶ expired                     └─▶ pending_second (second approval switched on meanwhile)
```

Every transition goes through one function (`move`) that checks the table
`TRANSITIONS` and writes a `response.proposal_status` audit entry with `from`,
`to`, the reason and the actor. Anything else is refused with
`InvalidTransitionError`; nothing changes.

## Where proposals come from

After each triage the planner's actions (WP-18) are stored as proposals, one
per incident, action, server and parameters (a unique index on the live
states enforces it). If triage runs again:

- an existing live proposal for the same action keeps its state; only its
  policy decision is refreshed;
- a plain `proposed` one that the new plan no longer has becomes `superseded`;
- anything a person already acted on stays as it is.

`response.proposal_created` is audited for each new proposal.

## Rules

| Rule | How it is enforced |
|------|--------------------|
| Only admins decide | approve, reject, execute and undo need an **active admin user of the proposal's tenant**. Viewers, inactive accounts, other tenants' admins and unknown ids are refused. |
| The approver is recorded | `approver_id` (and `first_approver_id` with two admins), timestamps, the note; the audit entries carry the user as actor. |
| Proposals expire | unapproved: after `proposal_ttl_minutes` (default 1440). Approved: must start within `execute_within_minutes` (default 60) of the approval. Failed ones expire on the same clock. The worker expires due proposals each detection run; approve and execute also check, so an expired proposal never runs even if the worker is behind. |
| Policy is asked again | at approval (a denied action cannot be approved), and by the executor right before it runs (WP-19). A denial at execution fails the proposal. So switching response off, turning dry-run on, adding a protected network or closing the incident after approval is honored. |
| Approvers must still be admins | if an approver was demoted or deactivated between approval and execution, execution is refused. |
| High-risk needs confirmation | irreversible or high-risk actions (`kill_sessions`, `isolate_server`, `release_server`) can only be approved with explicit confirmation. |
| Optional second admin | with `second_approval` on (off by default), those same actions need a second, **different** admin: the first approval moves the proposal to `pending_second`. The setting is read again at execution: if it was switched on after a single approval, the proposal goes back to `pending_second` instead of running. |
| Only via the workflow | the executor runs an action run only while its proposal is `executing`, and an undo only while the original proposal is `done`. A run created any other way, or for a rejected or expired proposal, is refused. |
| Stale runs | a proposal stuck in `executing` for more than 15 minutes (a crashed process) is marked `failed` on the next execute and may be retried; server actions are idempotent. |
| Undo | allowed for `done` proposals at any time (no expiry, no rate limit), still through every other policy check; `undone` only once the server confirms. |

Execution and undo are started by an admin, with the CLI or the API ([api.md](api.md)).
Nothing runs automatically after approval unless the caller asks
(`--execute`).

## Settings

Part of the tenant `response` setting (audited on change):

```
python -m app.cli tenant response --tenant <slug> \
    [--proposal-ttl 1440] [--execute-within 60] [--second-approval on|off]
```

## Commands (until the API, WP-21)

```
python -m app.cli user add  --tenant <slug> --email a@example.ch --role admin [--name "A. Admin"]
python -m app.cli user set  --tenant <slug> --email a@example.ch [--role viewer] [--active no]
python -m app.cli user list --tenant <slug>
python -m app.cli incidents show --tenant <slug> --id <incident>       # proposals with ids
python -m app.cli proposals list    --tenant <slug> [--incident <id>] [--open]
python -m app.cli proposals approve --tenant <slug> --id <p> --as <email> [--confirm] [--note ..] [--execute]
python -m app.cli proposals reject  --tenant <slug> --id <p> --as <email> [--note ..]
python -m app.cli proposals execute --tenant <slug> --id <p> --as <email>   # run or retry
python -m app.cli proposals undo    --tenant <slug> --id <p> --as <email> [--confirm]
python -m app.cli actions list      --tenant <slug> [--incident <id>]       # the runs
```

User accounts have no password yet (login arrives with WP-21). `--as` names
the admin responsible for the decision; whoever runs the CLI already has
shell access to the Bastion server.

## Tests

`backend/tests/test_approvals.py`: every (from, to) pair of the state machine,
every operation in every wrong state, who may decide (viewer, inactive, other
tenant, unknown), expiry (approval, execute window, worker, configurable),
policy changes after approval (response off, protected address, dry-run,
demoted approver, second approval switched on), confirmation, two admins,
the triage hook and the CLI. `tests/test_executor.py` checks the executor
refuses runs whose proposal is not `executing`. The container test
(`tests/test_server_kit_containers.py`) runs proposal → approval → SSH →
undo against real sshd on Debian and Ubuntu.
