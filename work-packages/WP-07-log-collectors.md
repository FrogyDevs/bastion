# WP-07 Log collectors
Milestone: M1 · Depends on: WP-06 · Size: M

## Goal
Reliable, resumable collection of the log sources needed by the v1 rules.

## Deliverables
- Collectors: Entra sign-in logs, directory audit logs, Unified Audit Log (Exchange/SharePoint/OneDrive activity as available), risky users and risky sign-ins, mailbox inbox rules
- Worker scheduling per tenant with per-source cursors (resume after restart, no gaps, no duplicates)
- Raw event storage (`raw_events`) with source, fetched_at, tenant_id
- Backfill option (e.g. last 7 days on first connect)
- Metrics/logging: lag per source, error counts

## Acceptance criteria
- With the mock: collecting twice yields no duplicates; restart resumes from cursor
- Failure of one source does not stop the others
- Throttling is handled without data loss

## Out of scope
Normalization (WP-08), detection.
