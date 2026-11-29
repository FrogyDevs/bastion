# WP-23 UI: audit log, settings, feedback
Milestone: M5 · Depends on: WP-22 · Size: M

## Goal
Complete the product surface: transparency, configuration and learning data.

## Deliverables
- Audit log view with search/filter and chain-verification status
- Servers: enroll, download bundle, test, revoke, health and last-seen; settings: rule enable/disable and thresholds, protected accounts and IPs, response enabled switch (with the bastion-action install steps), retention, notification recipients
- True positive / false positive buttons on incidents, with optional comment (stored for the eval dataset and future AI)
- Export of labeled incidents in the `/eval` label format
- Language switch scaffolding (EN now, DE later)

## Acceptance criteria
- Playwright smoke tests for settings change and feedback
- Changing settings creates audit entries
- Export validates against the eval schema

## Out of scope
Email notifications, new rules.
