# WP-04 Append-only audit log
Milestone: M0 · Depends on: WP-03 · Size: S

## Goal
A tamper-evident record of everything the system detects, proposes, approves and executes.

## Deliverables
- `audit_log` table: id, tenant_id, timestamp, actor (user/system), event_type, target, payload (JSON), previous_hash, hash
- `app/audit` module: `record(...)` and `verify_chain(tenant_id)`
- DB-level protection: no UPDATE/DELETE for the app role
- Event type enum, documented

## Acceptance criteria
- Tests: records are chained; altering a row makes `verify_chain` fail
- App DB role cannot update or delete audit rows
- Payload passes through the redaction helper (no secrets stored)

## Out of scope
UI to view the log (WP-23), export.
