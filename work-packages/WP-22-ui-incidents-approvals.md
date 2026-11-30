# WP-22 UI: incidents and approvals
Milestone: M5 · Depends on: WP-21 · Size: L

## Goal
The main working screens for an admin: see what happened, decide what to do.

## Deliverables
- Login with TOTP
- Incident list (filters by severity/status/user, sorting)
- Incident detail: summary, timeline, evidence, enrichment, suggested actions with risk labels, approve / reject / undo, dry-run indicator
- Clear confirmation for risky or irreversible actions
- Loading, empty and error states; accessible and responsive layout

## Acceptance criteria
- Playwright smoke tests: login, open incident, approve an action (against mocked API), reject, undo
- No secrets or raw tokens shown in the UI
- Usable on a laptop and tablet width

## Out of scope
Audit log view, settings screens, feedback buttons (WP-23).

## Decisions (implementation)
- Stack additions (pinned): `@tanstack/react-query` for server state, `react-router` for the two routes (`/` list, `/incidents/:id` detail); no component library, plain CSS with risk and status badges.
- API additions: incident filters (`severity`, `status`, `user`) and `sort` (`last_seen`, `first_seen`, `severity`, `alerts`, a closed list); `GET /incidents/{id}/evidence` returns the same redacted bundle triage uses; proposals carry `title`, `risk`, `irreversible` and `undoable` from the action catalogue.
- The CSRF token lives in memory only and comes back from `/auth/me` after a reload; nothing is put in local or session storage.
- Confirmation: every action that changes a server opens a dialog naming the server and target; irreversible or high-risk actions need the target typed before the button enables. Rejecting needs a note. Dry-run mode is shown on the page and on each run.
- Viewers see proposals and runs but no decision buttons; the API enforces the same.
- Playwright smoke tests run against a mocked API (`e2e/mock-api.ts`) at laptop (1366 px) and tablet (820 px) widths, in the official Playwright image (`npm run test:e2e:docker`) and in CI.
