# WP-06 Graph client with mock and fixtures
Milestone: M1 · Depends on: WP-05 · Size: M

## Goal
A single, well-tested Microsoft Graph client used by all collectors and actions, plus a mock for offline tests.

## Deliverables
- `GraphClient` interface + real implementation (token handling, pagination, retry with backoff, rate-limit handling, request timeouts)
- `MockGraphClient` serving recorded/anonymized JSON fixtures
- Fixture set for sign-ins, audit logs, risky users, mailbox rules (anonymized)
- Error taxonomy (auth, permission, throttling, transient)

## Acceptance criteria
- Tests cover pagination, 429 backoff, token refresh, permission errors
- All later tests can run without network using the mock
- No customer data in fixtures

## Out of scope
Collectors' scheduling logic (WP-07), write operations (WP-19).
