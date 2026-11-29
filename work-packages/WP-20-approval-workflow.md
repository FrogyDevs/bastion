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
