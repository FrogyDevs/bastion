# WP-03 Database, tenancy and migrations
Milestone: M0 · Depends on: WP-02 · Size: M

## Goal
A PostgreSQL schema foundation with strict multi-tenant isolation.

## Deliverables
- SQLAlchemy 2 base, session handling, Alembic migrations
- Core tables: `tenants`, `users` (admin accounts), `settings`
- Tenant-scoped repository pattern: every query requires `tenant_id`
- Test fixtures for two tenants
- Documentation of the data model conventions (IDs, timestamps in UTC, soft vs hard delete)

## Acceptance criteria
- Migrations apply and roll back cleanly
- Tests prove tenant A cannot read or modify tenant B data through the repository layer
- Queries without tenant scope are impossible or fail loudly

## Out of scope
Event, alert and incident tables (added by their own WPs), authentication.
