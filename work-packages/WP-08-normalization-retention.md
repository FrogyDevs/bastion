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
