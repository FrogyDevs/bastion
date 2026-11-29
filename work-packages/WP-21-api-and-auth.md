# WP-21 API layer and admin authentication
Milestone: M5 · Depends on: WP-20 · Size: M

## Goal
A secure REST API for the UI, with proper admin login.

## Deliverables
- Auth: admin login with password hashing (argon2/bcrypt), TOTP second factor, session or token handling with expiry, brute-force protection
- Roles: admin, viewer; enforced on every endpoint
- Endpoints: tenants/connection, incidents (list/detail/status), alerts, proposals (approve/reject/undo), audit log (read), settings, feedback (true/false positive)
- OpenAPI schema, consistent error format, pagination
- CORS/CSRF handling, security headers, rate limiting

## Acceptance criteria
- Authorization tests: viewer cannot approve; user of tenant A cannot access tenant B
- Auth tests: lockout, TOTP, expired sessions
- No endpoint returns secrets

## Out of scope
UI, email.
