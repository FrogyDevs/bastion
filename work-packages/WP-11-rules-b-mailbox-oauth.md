# WP-11 Rules B: mailbox and OAuth abuse
Milestone: M2 · Depends on: WP-09 · Size: M

## Goal
Detect business-email-compromise persistence and malicious app consent.

## Rules
6. New inbox rule that forwards, deletes or hides mail
7. External mail forwarding enabled
8. Suspicious OAuth app consent (high-privilege scopes, unverified publisher)

## Deliverables
Per rule: implementation, MITRE mapping, config, unit tests (positive + benign), doc in `/docs/rules/`. Stores enough rule/consent detail in the alert evidence to allow undo later (WP-19).

## Acceptance criteria
- At least 3 positive and 3 benign cases per rule
- Alert evidence contains the full original rule/consent JSON needed for restore
- No engine changes required

## Out of scope
Deleting rules or revoking consent (WP-19).
