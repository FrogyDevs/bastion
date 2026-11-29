# Data model conventions

These rules apply to every table. Later work packages add tables (events,
alerts, incidents, audit log, proposals); they follow the same conventions.

## IDs
- Primary key `id` is a UUIDv4, generated in Python (`uuid.uuid4`) with a
  DB-side default `gen_random_uuid()` for rows inserted outside the ORM.
- IDs are opaque. Never derive meaning from them or expose sequential counters.

## Timestamps
- `created_at` and `updated_at` are `timestamptz`, set by the database (`now()`).
- All times are stored and compared in **UTC**. Convert to local time only in the UI.

## Tenancy
- Every row that belongs to a customer has a non-null, indexed `tenant_id`
  (FK to `tenants.id`, `ON DELETE RESTRICT`). Such models inherit `TenantScoped`.
- Access tenant data only through a `TenantRepository` (`app/core/tenancy.py`).
  It filters every read and write by its `tenant_id` and stamps new rows.
- A session-wide guard rejects any ORM SELECT/UPDATE/DELETE that touches a
  tenant-scoped table (as an entity, in a JOIN, FROM or subquery) without a
  tenant scope, raising `UnscopedQueryError`. Scoped queries also get
  `tenant_id = :tid` criteria added automatically.
- Deliberate cross-tenant access (retention, tenant administration) must opt out
  explicitly with `execution_options(unscoped=True)`, and must be reviewed.
- Do not use raw `text()` SQL for tenant data: the guard can't see into it.
- `tests/test_tenancy.py` proves tenant A can't read, update or delete tenant B rows.

## Deletes
- **Hard delete** is the default (data minimisation; retention jobs remove expired data).
- **Soft delete** is used only where a work package requires it. Such tables add a
  nullable `deleted_at timestamptz` and repositories exclude those rows by default.
- The audit log (WP-04) is append-only: never updated or deleted by the app.

## Naming
- Tables: plural snake_case (`tenants`, `users`, `settings`).
- Constraints follow `app/models/base.py::NAMING_CONVENTION`
  (`pk_<table>`, `fk_<table>_<col>_<ref>`, `uq_<table>_<cols>`, `ix_<table>_<col>`).
- Enums are PostgreSQL enum types with lowercase values (`user_role`: admin, viewer).

## Core tables (WP-03)
| Table | Purpose | Key columns |
|---|---|---|
| `tenants` | A customer organization (the scope itself) | `name`, `slug` (unique), `is_active` |
| `users` | UI accounts for one tenant | `tenant_id`, `email` (unique per tenant), `role`, `password_hash` (set in WP-21), `is_active` |
| `settings` | Per-tenant key/value configuration | `tenant_id`, `key` (unique per tenant), `value` (JSONB) |

## Migrations
- Alembic, in `backend/migrations/versions/`, numbered `0001_…`, `0002_…`.
- Every migration has a working `downgrade()`. `tests/test_migrations.py` runs
  upgrade → downgrade → upgrade and checks the models match the migrations.
- Run: `cd backend && DATABASE_URL=... uv run alembic upgrade head`.
  In compose, the one-shot `migrate` service runs this before api and worker start.
