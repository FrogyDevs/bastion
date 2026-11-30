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

## Decisions (implementation)
- Server-side sessions (Postgres, hashed token) in an HttpOnly, SameSite=Strict, Secure cookie; idle 30 min, absolute 12 h. Chosen over JWT for instant revocation (logout, password/TOTP change, deactivation).
- CSRF: synchronizer header `X-CSRF-Token`, derived from the session token (all tabs share it). No CORS at all: the UI is same-origin.
- Passwords: argon2id via `argon2-cffi`; TOTP via `pyotp`, required by default, each code single-use, secret encrypted with the master key. Both dependencies pinned.
- Brute force: per-account lockout (5 failures → 15 min) plus per-address throttle (30 failures / 15 min) in Postgres; a per-address request limit (300/min) in memory. Client addresses come from X-Forwarded-For only when sent by the UI container, which now has a fixed address (`UI_ADDRESS`).
- Account setup stays in the CLI for v1 (`user password` reads stdin, `user totp` shows the secret once); self-service is for the UI work packages.
- The audit log is admin-only over HTTP (it holds addresses and account ids). Feedback is stored on the incident (`feedback`) and does not change the status.
- All errors use `{"error": {"code", "message"}}`, which also changed the enrollment endpoint's error body (enroll.sh only checks the status code).
- HTTPS termination is not part of this WP (WP-26); the port-80 demo override sets `AUTH_COOKIE_SECURE=false`.
