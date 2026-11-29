# WP-08 Event normalization, dedup and retention
Milestone: M1 · Depends on: WP-07 · Size: M

## Goal
One consistent internal event schema that all rules consume, with configurable retention.

## Deliverables
- Normalized `events` table/schema: tenant_id, event_id, time, source, category, actor (user, IP, device, app), target, outcome, geo placeholder, raw_ref
- Mappers per source (raw → normalized) with unit tests on fixtures
- Deduplication by stable event key
- Retention job (default 90 days, per-tenant setting) with audit entry
- Schema versioning field

## Acceptance criteria
- Every fixture event normalizes without data loss of fields rules need
- Re-running normalization is idempotent
- Retention deletes only expired data for the right tenant

## Out of scope
Rules, enrichment (geo/IP data added in WP-15).

## Decisions (2026-11-29)
- Normalization runs in the worker (every 5 s) on settled raw rows, tracked with a `normalized` flag on `raw_events` (no cursor, so rows committed out of id order are never skipped).
- Upsert on a stable `event_key`, so re-running is idempotent; late auditd records update their event.
- Every parser action is mapped or listed in `IGNORED_ACTIONS`; a test enforces it on all fixtures.
- Untrusted values are type-checked before typed columns (IP, ints, caps); event time falls back to receive time if more than 5 min in the future.
- Retention is measured on `received_at` (our clock), per tenant setting `retention_days` (1-3650, default 90), audited per run.
- See docs/events.md.
