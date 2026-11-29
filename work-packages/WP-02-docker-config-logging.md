# WP-02 Docker Compose, config and logging
Milestone: M0 · Depends on: WP-01 · Size: S

## Goal
One command starts api, worker, db and ui locally, with typed configuration and structured logging.

## Deliverables
- `deploy/docker-compose.yml` (api, worker, postgres, ui) with healthchecks
- Dockerfiles for backend and frontend
- Typed settings (Pydantic Settings) loaded from env; `AI_ENABLED=false`, `AI_ENDPOINT`, `AI_MODEL` reserved but unused
- Structured JSON logging with request IDs; log redaction helper for secrets
- `/health` and `/ready` endpoints

## Acceptance criteria
- `docker compose up` brings all services healthy
- Missing required config fails fast with a clear message
- Test proves secrets are redacted in logs

## Out of scope
Database schema, auth, any log ingestion code, any AI code.
