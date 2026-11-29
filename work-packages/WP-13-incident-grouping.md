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

## Decisions (2026-11-29)
- Alert refs are `alerts.incident_id` (FK, partial index on ungrouped alerts), not an array on the incident.
- Link keys: source IP (tenant-wide), user on server, and same server within a shorter 2 h window for alerts without user or IP. Accounts only tried in a spray are not keys.
- The oldest matching open incident wins; incidents are never merged. Resolved and false-positive incidents take no new alerts.
- Escalation: +1 for entry + post-compromise stages, +1 for four or more stages, capped at critical. base_severity is kept so the escalation can be explained.
- Grouping runs in the worker's detect job, in the same transaction as detection.
- Closing an incident closes its alerts; reopening reopens them. Every transition is audited with actor and note.
