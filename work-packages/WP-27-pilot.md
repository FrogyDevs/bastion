# WP-27 Pilot
Milestone: M6 · Depends on: WP-26 · Size: L

## Goal
Learn from 1–2 real KMUs (a handful of their Debian/Ubuntu servers each) before investing further, and collect labeled data.

## Deliverables
- Pilot agreement: scope, data handling (nDSG/GDPR), no liability for actions in propose-only mode, exit terms
- Phase 1: read-only and propose-only for 2–4 weeks; response switched off
- Weekly review: false positives, missed events, usability issues, time to triage
- Labeled incidents exported to `/eval`
- Pilot report with metrics against the success criteria in PLAN.md and a go/no-go recommendation, including whether AI is worth adding

## Acceptance criteria
- Success criteria in PLAN.md section 9 measured and documented
- Zero unintended actions on real servers
- Decision recorded: continue / adjust / stop; AI yes/no

## Out of scope
Enabling automatic execution for the customer before the report is reviewed.
