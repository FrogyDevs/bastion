# Bastion

A privacy-first security operations center for small and mid-sized businesses that run their own Linux servers (Debian/Ubuntu).
Servers forward their logs over TLS (no agent); Bastion detects threats with deterministic rules and proposes response actions that a human approves.
No customer log data leaves the customer's network. Version 1 has no AI.

See `PLAN.md` for scope and milestones, `CLAUDE.md` for principles and conventions,
and `work-packages/` for the task breakdown.

## Repository layout

```
backend/    Python 3.12 / FastAPI service and worker
frontend/   React + TypeScript + Vite UI
deploy/     Docker Compose and environment examples
eval/       Labeled datasets and scoring scripts
docs/       Architecture, data model, permissions, runbooks
```

## Prerequisites

- [uv](https://docs.astral.sh/uv/) (manages Python 3.12 and the backend virtualenv)
- Node.js 22 LTS and npm
- Docker with the Compose v2 plugin

## Run the stack

```bash
cp deploy/.env.example deploy/.env   # set POSTGRES_PASSWORD
docker compose -f deploy/docker-compose.yml up -d --build
```

See `deploy/README.md`.

## Backend

```bash
cd backend
uv python install 3.12
uv sync                      # creates .venv from uv.lock
uv run ruff check .          # lint
uv run ruff format --check . # formatting
uv run mypy                  # strict type check of app/
uv run pytest                # tests
```

Database tests need a PostgreSQL. Start a throwaway one and point the tests at it
(tests that need it are skipped when `TEST_DATABASE_URL` is unset; CI sets
`REQUIRE_DB_TESTS=1` so they can never be silently skipped there):

```bash
eval "$(scripts/test-db.sh up)"    # prefix with DOCKER="sudo docker" if needed
cd backend && uv run pytest
scripts/test-db.sh down
```

Migrations: `cd backend && DATABASE_URL=postgresql://... uv run alembic upgrade head`.
Data model conventions: `docs/data-model.md`.

## Frontend

```bash
cd frontend
npm ci
npm run lint       # ESLint, zero warnings allowed
npm run typecheck  # tsc
npm test           # vitest
npm run dev        # dev server on http://localhost:5173
npm run test:e2e:docker  # Playwright smoke tests (mocked API) in the official image
```

## Pre-commit hooks

```bash
uvx pre-commit install
```

The hooks run the same lint and type checks as CI and refuse `.env` files.

## Configuration and secrets

Copy `.env.example` to `.env` and fill in values. `.env` is git-ignored; never commit secrets.

## CI

`.github/workflows/ci.yml` runs lint, type checks and tests for both parts on every push and pull request.
