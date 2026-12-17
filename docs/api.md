# API and admin login (WP-21)

The REST API the UI uses. Everything except `/health`, `/ready`, `/enroll*`
and `/auth/login` needs a logged-in user. Behind the UI it is served under
`/api` (nginx proxies `/api/` to the api container). Swagger UI and the
OpenAPI schema are off unless `API_DOCS=true`, and never served in
production; the endpoint list below is the reference.

## Who can connect

Three layers, from the outside in:

1. **Network.** Nothing of Bastion listens on a public address. In the lab the
   UI is bound to the server's loopback (`127.0.0.1:80`) and reached only
   through an SSH tunnel: `ssh -L 8080:127.0.0.1:80 ubuntu@<server>`, then
   `http://localhost:8080`. Production puts TLS and access control in front
   (WP-26).
2. **Proxy routes.** nginx passes on only the routes the UI calls
   (`auth/login|logout|me`, `tenant`, `incidents`, `alerts`, `proposals`,
   `settings/response`, `audit`) and enrollment (`enroll`,
   `enroll/install.sh`). Everything else under `/api/` (health, docs,
   schema, unknown paths) is 404, and so is a UI route typed into the address
   bar (`Sec-Fetch-Mode: navigate`). Request bodies are capped at 64 KiB.
3. **API peer allowlist**, below.

Only the UI's nginx talks to the API. The api container publishes no port, and
`API_ALLOWED_PEERS` (set by compose to the UI's fixed address `UI_ADDRESS`
plus loopback for the health check) makes the API refuse every other TCP peer
with `403 {"error": {"code": "forbidden", "message": "not allowed"}}`. That
covers the worker, the receiver and anything else on the compose network,
including monitored servers in a lab. The check reads the socket address
before `X-Forwarded-For` is applied, so a direct caller cannot pretend to be
the proxy. Enrollment therefore goes through the UI too:
`PUBLIC_URL=https://<host>/api`.

The peer check decides *which program* reaches the API; who reaches the UI is
decided by layer 1, and after that login, CSRF, roles and rate limits apply.
Empty `API_ALLOWED_PEERS` (the default outside compose) means no restriction.

## Login

```
POST /api/auth/login   {"tenant": "alpha", "email": "a@alpha.ch", "password": "…", "totp": "123456"}
→ 200 {"user": {...}, "csrf_token": "…", "expires_at": "…", "idle_minutes": 30}
  Set-Cookie: bastion_session=…; HttpOnly; Secure; SameSite=Strict; Path=/
GET  /api/auth/me      → the same body (fetch the CSRF token again after a reload)
POST /api/auth/logout  → ends the session server-side
```

| Topic | Behaviour |
|-------|-----------|
| Passwords | argon2id (`argon2-cffi`), 12–256 characters, rehashed on login when the parameters change. Set with the CLI, read from stdin, never as an argument. |
| Second factor | TOTP (RFC 6238, 30 s, ±1 step). Required by default (`AUTH_REQUIRE_TOTP=true`): users without TOTP cannot log in. Each code works once. The secret is encrypted with the master key. |
| Failures | Every failure (unknown tenant or user, wrong password or code, locked, inactive) gets the same 401 answer. The audit log has the reason (`auth.login_failed`), never the attempted password or, for unknown users, the attempted name. |
| Lockout | `AUTH_MAX_FAILURES` (5) wrong passwords or codes lock the account for `AUTH_LOCKOUT_MINUTES` (15), audited as `auth.locked`. |
| Per address | `AUTH_IP_MAX_FAILURES` (30) failed logins from one address in 15 minutes → 429 for that address. |
| Sessions | Random 256-bit token in the cookie; only its SHA-256 is stored (`user_sessions`). Ends after `AUTH_SESSION_IDLE_MINUTES` (30) without use, after `AUTH_SESSION_ABSOLUTE_HOURS` (12), on logout, when the password or TOTP changes, or when the user or tenant is deactivated. Role changes apply on the next request. |
| CSRF | Every POST/PUT/DELETE needs `X-CSRF-Token` (from login or `/auth/me`), plus the SameSite=Strict cookie. The token is derived from the session token, so all tabs share it. |
| Origin | A browser write (POST/PUT/PATCH/DELETE) with `Sec-Fetch-Site: cross-site`, `Origin: null` or an `Origin` whose host is not the request's own host gets 403 `cross_origin`, login included. Requests without these headers (scripts, the CLI) are left to CSRF and login. Added after the 2026-12-06 stress test. |
| CORS | None: the UI is same-origin, cross-origin requests get no CORS headers. |
| Headers | `Content-Security-Policy: default-src 'none'`, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `Cache-Control: no-store`, HSTS when cookies are Secure. |
| Rate limit | `API_RATE_PER_MINUTE` (300) requests per client address (429 with `Retry-After`). Client addresses come from `X-Forwarded-For` only when sent by `TRUSTED_PROXIES` (the UI container's fixed address). |

Account setup (until self-service in the UI):

```
python -m app.cli user add      --tenant alpha --email a@alpha.ch --role admin
echo 'a long passphrase' | python -m app.cli user password --tenant alpha --email a@alpha.ch
python -m app.cli user totp     --tenant alpha --email a@alpha.ch     # secret + otpauth URI, once
python -m app.cli user set      --tenant alpha --email a@alpha.ch --active no
```

With `docker compose exec`, pass `-T` and pipe the password (or run without `-T`
and type it twice).

## Roles

| | viewer | admin |
|-|:-:|:-:|
| Read incidents, alerts, proposals, servers, response settings | ✓ | ✓ |
| Approve, reject, execute, undo proposals | | ✓ |
| Incident status, true/false-positive feedback | | ✓ |
| Change response settings | | ✓ |
| Read the audit log (holds addresses and account ids) | | ✓ |

Every user belongs to one tenant, and every query is scoped to it: another
tenant's ids answer 404.

## Endpoints

| Method and path | Role | |
|-----------------|------|-|
| `GET /tenant` | any | name, response on/off, servers with connection state |
| `GET /incidents?status=new&limit=50&offset=0` | any | page of incidents, newest activity first |
| `GET /incidents/{id}` | any | incident, its alerts and proposals |
| `POST /incidents/{id}/status` `{"status": "resolved", "note": ""}` | admin | lifecycle (WP-13 rules) |
| `POST /incidents/{id}/feedback` `{"verdict": "true_positive", "note": "", "severity": "high", "playbook": "block_ip"}` | admin | analyst label, audited; status unchanged; severity and playbook only for true positives |
| `GET /alerts?incident_id=&limit=&offset=` | any | page of alerts |
| `GET /proposals?incident_id=&status=&open_only=true` | any | proposals (WP-20) |
| `GET /proposals/{id}` | any | proposal with its runs |
| `POST /proposals/{id}/approve` `{"confirm": false, "note": null, "execute": false}` | admin | |
| `POST /proposals/{id}/reject` `{"note": "…"}` | admin | |
| `POST /proposals/{id}/execute` | admin | run or retry |
| `POST /proposals/{id}/undo` `{"confirm": false}` | admin | |
| `GET /settings/response`, `PUT /settings/response` | any / admin | partial update, audited |
| `GET /audit?event=response.&target=&limit=&offset=` | admin | newest first |
| `POST /audit/verify` | admin | checks the hash chain now; `{ok, entries, broken_at_seq, reason, checked_at}`; audited |
| `GET /audit?actor=<user id>&since=&until=` | admin | more filters on the audit list (WP-23) |
| `GET /servers` | any | servers with health: lines in 15 min, unparsed %, certificate, SSH settings |
| `POST /servers` `{"name": "web1"}` | admin | adds a pending server |
| `POST /servers/{id}/enroll` `{"ttl_s": 3600}` | admin | one-time install command; shown once, never stored readable |
| `POST /servers/{id}/test` | any | read-only checks: enrolled, certificate, logs, heartbeat, streams, response |
| `PUT /servers/{id}/context` `{"role", "criticality", "maintenance_windows", "admin_networks"}` | admin | enrichment context |
| `PUT /servers/{id}/ssh` `{"host", "port", "host_key"}` | admin | response target and pinned host key |
| `POST /servers/{id}/revoke` `{"reason": "…"}` | admin | certificate refused from now on; not undoable |
| `GET /settings/rules`, `PUT /settings/rules/{id}` `{"override": {"enabled": false, "severity": "low", …}}` | any / admin | per-tenant rule switch, severity and thresholds; `{}` resets |
| `GET`/`PUT /settings/protected-accounts` `{"accounts": […]}` | any / admin | `root` and `bastion` are always protected |
| `GET`/`PUT /settings/retention` `{"days": 90}` | any / admin | 1 to 3650 days |
| `GET`/`PUT /settings/notifications` `{"recipients", "min_severity", "mode", "max_per_hour"}` | any / admin | used by WP-24 |
| `GET /settings/response/install` | any | executor public key, fingerprint and the `install-response.sh` command |
| `POST /settings/response/executor-key` `{"rotate": false}` | admin | creates (or replaces) the tenant's executor key; the private key never leaves the server |
| `GET /eval/export?since=` | admin | labeled incidents as redacted `/eval` scenarios (file download); audited |

Pages look like `{"items": [...], "total": 12, "limit": 50, "offset": 0}`
(`limit` at most 200).

## Errors

Always `{"error": {"code": "...", "message": "..."}}`: `unauthenticated` (401),
`login_failed` (401), `forbidden` or `csrf` (403), `not_found` (404),
`conflict` (409, e.g. a proposal in the wrong state or a policy refusal),
`bad_request` (400, invalid settings), `invalid_request` (422, with
`fields: [{"field", "problem"}]` but never the submitted values),
`rate_limited` (429).

## What the API never returns

Responses are explicit models (`app/api/schemas.py`), never whole database
rows: no password hashes, TOTP secrets, session or CSRF hashes, private keys
or encrypted key material. `tests/test_api.py` checks every read endpoint and
the OpenAPI schema for them.
