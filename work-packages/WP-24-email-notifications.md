# WP-24 Email notifications
Milestone: M5 · Depends on: WP-21 · Size: S

## Goal
Admins get told about important incidents without watching the UI.

## Deliverables
- SMTP configuration (host, port, TLS, credentials stored securely) with a test-send button
- Notification on new incidents at or above a configurable severity; digest option
- Plain-language email with a link to the incident (no sensitive details beyond what is needed)
- Throttling to avoid floods; failures logged and shown in settings

## Acceptance criteria
- Tests with a fake SMTP server
- No secrets in logs; TLS enforced by default
- Flood scenario sends at most the configured number of emails

## Out of scope
Chat integrations, SMS.
