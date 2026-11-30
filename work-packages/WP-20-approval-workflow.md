# WP-20 Approval workflow
Milestone: M4 · Depends on: WP-19 · Size: M

## Goal
The state machine between "proposed" and "executed" with a clear audit trail.

## Deliverables
- `action_proposals` table and states: proposed → approved/rejected → executing → done/failed → (undone)
- Rules: only admins approve; the approver is recorded; proposals expire after a configurable time; re-check policy at execution time
- Optional second-person approval flag for high-risk actions (off by default)
- Service layer used by the API (WP-21)
- Audit entries for every transition

## Acceptance criteria
- Tests for all valid and invalid transitions
- Expired or stale proposals cannot be executed
- Policy changes between approval and execution are honored

## Out of scope
HTTP API, UI.

## Decisions (implementation)
- Proposals are rows in `action_proposals` (one per incident, action, server and parameters, unique among live states); the incident keeps its `proposals` JSON as the planner's latest view.
- Extra states beyond the brief: `pending_second` (first of two admins approved), `expired`, `superseded` (re-triage dropped a still-untouched proposal). `failed` may be retried until the execute window ends.
- Expiry has two clocks: unapproved proposals after `proposal_ttl_minutes` (24 h), approved ones must start within `execute_within_minutes` (60 min) of the approval. The worker expires due proposals on each detection run; approve and execute check too.
- Second approval applies to the actions that already need confirmation (irreversible or high risk) and is re-read at execution; switching it on after a single approval sends the proposal back to `pending_second`.
- An approver who is demoted or deactivated before execution blocks the run.
- The executor now refuses any run whose proposal is not `executing` (or, for an undo, `done`), so the old `actions approve/run/undo` CLI was replaced by `proposals ...` and nothing can skip the workflow.
- Until login exists (WP-21) the CLI takes `--as <admin email>`; `user add|set|list` manage accounts (audited).
