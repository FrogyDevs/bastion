# CLAUDE.md

Working title: **Bastion** — a privacy-first SOC for small and mid-sized businesses (KMUs).
It watches customers' Linux servers (Debian/Ubuntu, logs forwarded over rsyslog TLS, no agent), detects threats with deterministic rules, and proposes (and, once approved, executes over SSH forced commands) response actions.
**Version 1 has no AI.** The design leaves clean extension points so a **local LLM** can be added later without rewriting the core. No customer log data ever leaves the customer's network.

See `PLAN.md` for scope, milestones and task order. Do not build outside the current milestone.

## Product principles
1. **Privacy first:** no calls to external services with customer data. If AI is added later, it is a local model behind an OpenAI-compatible endpoint (Ollama / vLLM / llama.cpp), swappable via config.
2. **Approve-then-act:** the system proposes, a human approves, the system executes. Nothing runs without an approved action record.
3. **Deterministic core, AI optional on top:** detection rules, enrichment, playbook mapping and the policy engine are plain code and must work fully without AI. AI (later) may only classify, summarize, explain and pick from allowed playbooks.
4. **AI is the last step and always optional:** the product must be fully useful without it (KMUs often have no GPU). AI work only starts at milestone M7, after the pilot, and must fall back to rules on any failure.
5. **AI-ready, not AI-dependent (v1):** do NOT add any LLM dependency, model code or prompts in v1. Do keep the extension points listed under "AI extension points" below, and keep `AI_ENABLED=false` as the default.
6. **Reversible by default:** every response action must have a defined undo, or be flagged as irreversible and need explicit confirmation.
7. **Everything is audited:** every detection, proposal, approval and execution (and later, every AI call) is written to an append-only audit log.

## AI extension points (build now, implement later)
- `app/triage/base.py`: a `Triager` protocol (`triage(incident, evidence) -> TriageResult`). v1 ships only `RuleBasedTriager` (severity from rules, templated summary). A future `LLMTriager` implements the same interface.
- `TriageResult` is a versioned Pydantic schema with `source` ("rules" | "llm"), `severity`, `summary`, `evidence_refs`, `suggested_playbook`, `confidence` (nullable). The DB and UI already store and show these fields.
- `app/triage/evidence.py`: builds a size-limited, **redacted** evidence bundle per incident. Used by the UI in v1, reusable as the LLM input later.
- `app/respond/proposals.py`: a `ProposalProvider` protocol. v1 maps rule → playbook in code; later an LLM may choose among the same playbooks. Output always passes the policy engine.
- Config: `AI_ENABLED=false`, `AI_ENDPOINT`, `AI_MODEL` are reserved but unused in v1.
- `/eval`: labeled incident dataset and a scoring script that works on any `Triager`, so the rule-based triager is the baseline AI must beat.

## Security rules (non-negotiable)
- Treat ALL log content (usernames, subjects, filenames, user agents, etc.) as **untrusted input**. It can contain prompt injection.
- Proposals come from code in v1. If an LLM is added later, it never calls response actions directly: it outputs a structured proposal (JSON, schema-validated), the **policy engine** (code) decides if the action is allowed, and a human approves it.
- Future LLM output must be constrained by JSON schema / grammar. Reject and log anything that doesn't validate. Never `eval`, never build shell commands or queries from model output.
- Never log secrets, tokens or full credentials. Redact before storing or prompting.
- Secrets (CA and executor SSH private keys, DB passwords) come from environment variables or a secrets file, never from the repo. Never commit `.env`.
- Server identity comes **only** from the mTLS client certificate. Log content can never set or change tenant or server identity, and a compromised server may send forged logs: parse defensively, cap sizes and rates, never drop unknown lines silently.
- Least privilege on servers: the `bastion` account runs only the forced command `bastion-action`, which accepts only the fixed action IDs with validated arguments, and its sudo rules allow only the exact commands needed. Document every server-side privilege and why.
- Multi-tenant isolation: every DB query is scoped by `tenant_id`. Add tests that prove tenant A cannot read tenant B.
- Dependencies: pin versions, prefer well-maintained libraries, no unnecessary packages.

## Tech stack
- **Backend:** Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2 + Alembic, PostgreSQL, a simple worker (start with asyncio/arq; no Kafka).
- **Frontend:** React + TypeScript + Vite, a component library of your choice (keep it small), TanStack Query.
- **AI (later, not in v1):** local model via Ollama or vLLM (OpenAI-compatible API), wrapped in one module (`app/llm/`) so the model can be swapped.
- **Packaging:** Docker Compose (api, worker, db, ui). An optional `llm` service is added later. One command to start on a single on-prem server.
- **Tests:** pytest, httpx, Playwright for a few UI smoke tests. Ruff + mypy for Python, ESLint + tsc for the frontend.
- Editor: VS Code. Keep `.vscode/` settings minimal and shareable.

## Repository layout (target)
```
/backend
  /app
    /api          FastAPI routers
    /core         config, security, logging, tenancy
    /ingest       syslog TLS receiver, server enrollment (CA), log parsers
    /detect       detection rules (one file per rule) + engine
    /enrich       IP reputation (offline lists), geo, server and user context
    /triage       Triager protocol, RuleBasedTriager, evidence builder (AI plugs in here later)
    /respond      response actions, playbooks, proposals, policy engine, approvals, executor
    /audit        append-only audit log
    /models       SQLAlchemy models
  /tests
/frontend         React app
/deploy           docker-compose.yml, env examples
/server-kit       files installed on monitored servers: rsyslog/auditd config templates, bastion-action
/eval             labeled incident datasets + benchmark scripts
/docs             architecture, permissions, runbooks
```

## Conventions
- Small, focused commits. Conventional commit style (`feat:`, `fix:`, `test:`, `docs:`).
- Every detection rule has: ID, description, MITRE ATT&CK mapping, severity logic, unit tests with sample events.
- Every response action has: ID, required server-side privilege (exact sudo command), parameters schema, preconditions, undo, and tests with a mocked SSH executor plus a test of `bastion-action` in a disposable Debian/Ubuntu container.
- When AI is added later: prompts live in `app/llm/prompts/` as versioned files, not inline strings, and changing a prompt requires re-running the eval set.
- No business logic in routers. Routers validate and delegate.
- Type hints everywhere; `mypy --strict` on `app/`.
- Write the test first for detection rules and the policy engine.

## Commands (fill in as they are created)
- Start stack: `docker compose -f deploy/docker-compose.yml up`
- Backend tests: `cd backend && pytest`
- Lint/types: `ruff check . && mypy app`
- Frontend: `cd frontend && npm run dev | npm test | npm run lint`
- Triage eval: `cd backend && uv run python ../eval/run_eval.py --triager rules [--check]` (needs TEST_DATABASE_URL; later: `--triager <module:Class>`)

## How to work with me
- Read `PLAN.md` first and work on the current milestone only. Ask before expanding scope.
- Before big changes, state the approach in a few lines and wait for confirmation.
- Never run response actions against a real server in tests. Use a mocked SSH executor or disposable containers, and a dedicated test VM only when explicitly told.
- If something is ambiguous about security or data handling, stop and ask.
- Keep answers short; show diffs and test results rather than long explanations.
