# WP-09 Detection engine core
Milestone: M2 · Depends on: WP-08 · Size: M

## Goal
A rule framework that makes writing, testing and tuning rules cheap and consistent.

## Deliverables
- `Rule` base class: id, name, description, MITRE mapping, default severity, per-tenant config schema, `evaluate(events, context) -> alerts`
- Rule registry and runner (streaming and windowed evaluation)
- `alerts` table: tenant_id, rule_id, time, severity, entities, evidence event refs, status
- Per-tenant enable/disable and threshold overrides
- Test helper for feeding sample events to a rule
- One trivial demo rule to prove the pipeline end to end

## Acceptance criteria
- Runner is idempotent (same events → no duplicate alerts)
- Rule exceptions are isolated and logged, other rules keep running
- Per-tenant overrides respected in tests

## Out of scope
The real rules (WP-10 to WP-12), incident grouping (WP-13).
