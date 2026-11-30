# Audit log

Every detection, proposal, approval and execution (and, later, every AI call) is
written to an append-only, tamper-evident audit log. Module: `backend/app/audit/`.

## Usage

```python
from app.audit import Actor, EventType, record, verify_chain

record(session, tenant_id,
       actor=Actor.user(user.id),            # or Actor.system("worker")
       event_type=EventType.SETTINGS_CHANGED,
       target="setting:retention_days",
       payload={"old": 90, "new": 60})

status = verify_chain(session, tenant_id)   # ChainStatus(ok, entries, broken_at_seq, reason)
```

`record()` writes in the caller's transaction, so the audit entry commits or rolls
back together with the change it describes.

## Table `audit_log`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid | primary key |
| `tenant_id` | uuid | FK `tenants.id`; each tenant has its own chain |
| `seq` | bigint | 1, 2, 3 … per tenant; unique with `tenant_id` |
| `timestamp` | timestamptz | UTC, set by the app (it is part of the hash) |
| `actor_type` | enum | `user` or `system` |
| `actor_id` | text | user id, or component name for system actors |
| `event_type` | text | an `EventType` value |
| `target` | text | what the event is about, e.g. `user:<id>` (redacted) |
| `payload` | jsonb | event details (redacted, max 64 KiB) |
| `previous_hash` | text | `hash` of entry `seq-1`; 64 zeros for the first entry |
| `hash` | text | SHA-256, see below; unique |

## Hash chain

`hash = sha256(canonical_json({tenant_id, seq, timestamp, actor_type, actor_id,
event_type, target, payload, previous_hash}))`, where canonical JSON means sorted
keys, no whitespace, UTF-8, and the timestamp as ISO-8601 UTC with microseconds.

`verify_chain` walks a tenant's entries in `seq` order and checks that `seq` has no
gaps, that each `previous_hash` matches the previous entry's `hash`, and that every
`hash` recomputes. Editing, deleting or reordering any row breaks the chain at that
row. Writers take a per-tenant `pg_advisory_xact_lock`, so concurrent writers can't
fork a chain.

Limits: someone with full database superuser rights could rewrite a whole chain
from some point on and recompute all later hashes. Anchoring the latest hash
outside the database (e.g. a periodic export or signed checkpoint) is a hardening
item for WP-25.

## Append-only enforcement

1. **Grants.** The api and worker connect as a login role (default `bastion_api`)
   that is a member of the NOLOGIN group role `bastion_app`. Migration 0002 gives
   `bastion_app` normal access to app tables but only `SELECT, INSERT` on
   `audit_log`. Migrations run as the database owner (`POSTGRES_USER`) in the
   one-shot `migrate` service.
2. **Trigger.** `audit_log_no_update_delete` and `audit_log_no_truncate` reject
   UPDATE, DELETE and TRUNCATE for every role, the owner included.

The login role is created by `deploy/initdb/10-app-role.sh` from `APP_DB_PASSWORD`
when the database volume is first initialised. The password never lives in the repo.

## Redaction

`target` and `payload` pass through `app.core.redaction.redact()` before they are
hashed and stored: values under secret-looking keys (password, token,
client_secret, …) and inline secrets (bearer tokens, JWTs, `key=value`, URL
passwords) are replaced with `[REDACTED]`. Still, don't pass secrets in.

## Event types

| Value | When |
|---|---|
| `tenant.created` | a tenant is created |
| `tenant.updated` | tenant name/status changes |
| `policy.decision` | the policy engine allowed or denied a proposed action (WP-18; phase, action, params, server, reason codes, dry-run) |
| `response.action_approved` | a person approved one action (WP-19; incident, server, action, params, confirmed, undo of) |
| `response.action_started` | the executor is about to contact the server (exact command line, host, attempt, dry-run, the policy decision's audit seq) |
| `response.action_executed` | the server answered done, noop, dry_run or partial |
| `response.action_failed` | policy denied it at execution, setup failed (no host key, no executor key) or the server/ssh failed (stage, error) |
| `response.action_undone` | a done action was reverted by its undo action |
| `auth.login` / `auth.logout` | a session started (ip, TOTP used) or ended (WP-21) |
| `auth.login_failed` | reason (unknown, password, totp, totp_not_enrolled, locked, inactive), ip, failure count; never the attempted password |
| `auth.locked` | the account was locked after repeated failures (until, ip) |
| `user.password_set` / `user.totp_changed` | credentials changed (sessions ended); never the password or secret |
| `incident.feedback` | true/false-positive verdict with note |
| `response.proposal_created` | the planner stored a new proposal (WP-20; incident, server, action, params, allowed, expires at) |
| `response.proposal_status` | every proposal transition (from, to, reason; approver, run, execute-before, note where relevant) |
| `response.executor_key_created` | a tenant's executor SSH key was created or rotated (fingerprints only) |
| `server.ssh_changed` | a server's SSH address, port or pinned host key changed (old and new, host key as fingerprint) |
| `settings.changed` | a tenant setting changes (key, old, new), e.g. `retention_days` |
| `user.created` / `user.updated` / `user.deleted` | admin account changes |
| `retention.run` | a retention run for the tenant: days, cutoff, deleted event and raw event counts (WP-08) |
| `audit.chain_verified` | a chain verification was run (WP-23) |
| `server.created` | a server is added to a tenant (WP-05) |
| `server.enrollment_issued` | a one-time enrollment token is created (only its expiry is logged) |
| `server.enrolled` | a server enrolled and got a certificate (serial, fingerprint, replaced serial) |
| `server.revoked` | a server is revoked (reason) |
| `server.silent` | an active server stopped sending past its threshold (WP-07) |
| `server.resumed` | a silent server sent logs again (WP-07) |
| `incident.triaged` | an incident was (re-)triaged (WP-16; triager, severity, previous severity, playbook) |
| `server.context_changed` | role, criticality, maintenance windows or admin networks changed (WP-15; old and new values) |
| `detection.alert_created` | a rule raised a new alert: rule id and version, severity, title, event count (WP-09) |
| `incident.created` | alerts grouped into a new incident: alert ids, severity, stages (WP-13) |
| `incident.alert_added` | more alerts joined an open incident: alert ids (WP-13) |
| `incident.escalated` | an incident's severity rose: from, to, stages (WP-13) |
| `incident.status_changed` | an admin moved an incident: from, to, note (WP-13) |

Later work packages add their own types, using the `<area>.<action>` format:
`server.*` (WP-05, WP-07), `ingest.*` (WP-06), `detection.*` (WP-09), `incident.*` (WP-13), `policy.*` (WP-18),
`response.*` (WP-19/20), `auth.*` (WP-21). Add each new type to `EventType` and to
this table.

## Retention

The audit log is not covered by the event retention job. Exporting and archiving
it is out of scope for WP-04.
