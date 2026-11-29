# WP-05 M365 app registration and tenant onboarding
Milestone: M1 · Depends on: WP-03, WP-04 · Size: M

## Goal
A customer admin can connect their Microsoft 365 tenant with least-privilege permissions and revoke it again.

## Deliverables
- Docs: how to create the Entra app registration, with a table of every Graph permission and why it is needed (read-only permissions first; action permissions listed separately and requested only when response is enabled)
- Admin-consent flow (backend endpoints) that stores the tenant's Microsoft tenant ID and connection state
- Secure storage of client secret/certificate (encrypted at rest, never logged)
- Connection test endpoint ("can we read sign-in logs?")
- Disconnect/revoke flow
- Audit entries for connect, test, disconnect

## Acceptance criteria
- With a dev tenant: connect, test OK, disconnect works
- Secrets never appear in logs, API responses or the DB in plaintext
- Missing permissions produce a clear, actionable error

## Out of scope
Reading actual log data (WP-07), response permissions in use (WP-19).
