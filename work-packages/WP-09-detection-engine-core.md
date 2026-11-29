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

## Decisions (2026-11-29)
- Rules evaluate frozen `EventView`s (no DB in rule tests); the engine re-evaluates each rule over its lookback by receive time and upserts on `(tenant, rule, dedup_key)` — idempotent by construction, no cursors.
- One savepoint per rule: exceptions and failed stores are isolated and logged by rule id only.
- Per-tenant overrides in setting `rules`, validated by each rule's pydantic config (extra keys forbidden); invalid stored overrides fall back to defaults.
- Demo rule R00 (logging stopped). rsyslog's own stop line isn't reliably forwarded at shutdown, so the container e2e sends the same text through the real forwarding path; `syslog` facility is now forwarded by enroll.sh.
- See docs/detection.md.
