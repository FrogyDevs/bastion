# WP-01 Repo and tooling
Milestone: M0 · Depends on: none · Size: S

## Goal
A clean monorepo with linting, typing, testing and CI so every later WP starts from a green baseline.

## Deliverables
- Repo layout from CLAUDE.md (`/backend`, `/frontend`, `/deploy`, `/eval`, `/docs`)
- Backend: Python 3.12 project (pyproject), pytest, ruff, mypy strict on `app/`
- Frontend: Vite + React + TypeScript, ESLint, vitest
- Pre-commit hooks, `.gitignore` (incl. `.env`), `.env.example`
- CI workflow running lint, types, tests for both parts
- Minimal `.vscode/` settings and recommended extensions
- `README.md` with dev setup

## Acceptance criteria
- Fresh clone + documented steps → backend and frontend tests pass locally and in CI
- A deliberately broken lint/type/test fails CI
- No secrets in repo

## Out of scope
Docker, database, any application logic.
