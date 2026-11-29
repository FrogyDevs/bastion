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
