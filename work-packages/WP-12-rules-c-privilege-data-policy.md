# WP-12 Rules C: privilege, data and policy changes
Milestone: M2 · Depends on: WP-09 · Size: M

## Goal
Detect privilege abuse, data theft indicators and weakened security controls.

## Rules
9. Admin role assignment or privileged change outside normal pattern
10. Mass file download or sharing spike
11. Entra ID Protection risky user / risky sign-in passthrough
12. MFA or Conditional Access policy weakened or disabled

## Deliverables
Per rule: implementation, MITRE mapping, config, unit tests (positive + benign), doc in `/docs/rules/`. Baseline logic for "normal pattern" documented (e.g. rolling per-tenant baseline).

## Acceptance criteria
- At least 3 positive and 3 benign cases per rule
- Baselines handle new tenants with little history without flooding alerts
- No engine changes required

## Out of scope
Response actions, UI.
