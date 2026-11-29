# WP-13 Alerts to incidents grouping
Milestone: M2 · Depends on: WP-10, WP-11, WP-12 · Size: M

## Goal
Combine related alerts into one incident so admins see a story, not noise.

## Deliverables
- `incidents` table: tenant_id, title, severity, status (new, investigating, resolved, false positive), entities, first/last seen, alert refs
- Grouping logic: same user, source IP and/or server within a configurable time window; severity escalation when multiple stages appear (e.g. brute force → successful login → new sudoer → new cron job)
- Incident lifecycle and status transitions with audit entries
- Unit tests with multi-stage attack scenarios

## Acceptance criteria
- Scenario tests: a full account-takeover chain becomes one incident with raised severity
- Unrelated alerts stay separate
- Grouping is deterministic and idempotent

## Out of scope
Summaries and suggested playbooks (WP-16), UI.
