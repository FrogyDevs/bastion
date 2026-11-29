# WP-19 Graph action executor with undo and dry-run
Milestone: M4 · Depends on: WP-18, WP-06 · Size: L

## Goal
Safely execute approved actions against Microsoft 365, and undo them where possible.

## Actions
Revoke sessions · disable account · force password reset / MFA re-registration · delete inbox rule · revoke OAuth consent · (optional) block IP via Conditional Access named location

## Deliverables
- Executor: takes only an approved, policy-checked action record
- Pre-action snapshot stored (e.g. original inbox rule JSON, grant details, account state)
- Undo implementation per action where defined
- Dry-run mode that logs what would happen
- Result recording: success, failure, partial; idempotent retries
- Separate Graph permissions for actions, requested only when response is enabled
- Tests with `MockGraphClient`; one documented manual test checklist for a dev tenant

## Acceptance criteria
- Executor refuses anything without an approved record and passing policy check
- Undo restores the stored state in tests
- Failures never leave an action marked "done"
- Everything audited

## Out of scope
Approval UI, notifications.
