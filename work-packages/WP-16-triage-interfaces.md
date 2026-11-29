# WP-16 Triage interfaces and rule-based triager
Milestone: M3 · Depends on: WP-15 · Size: M

## Goal
The AI-ready seam: stable interfaces and a fully working rule-based implementation.

## Deliverables
- `Triager` protocol and versioned `TriageResult` schema (source, severity, summary, evidence_refs, suggested_playbook, confidence nullable)
- `RuleBasedTriager`: severity logic, templated plain-language summary (EN, structure ready for DE), ordered evidence list
- Evidence builder: size-limited, redacted bundle; log content marked untrusted
- `ProposalProvider` protocol and rule→playbook mapping stub (used by WP-18)
- Triage result stored on the incident; re-triage on new alerts
- Config flags `AI_ENABLED` (false) read but unused

## Acceptance criteria
- Tests: every rule produces a readable summary and valid TriageResult
- Evidence builder never includes secrets and respects size limits
- No LLM dependency anywhere in the codebase

## Out of scope
Any model, prompt or AI client code.

## Decisions (2026-11-29)
- `TriageResult` v1 adds `triager`, `details`, `next_steps`, `playbook_reason` and `language` to the CLAUDE.md fields. It has no timestamp, so triage stays deterministic; `incidents.triaged_at` records when.
- Severity is the incident's (rules + grouping escalation), with at most one enrichment-based adjustment (critical server or a login from a listed address raises it; maintenance window plus admin network lowers it).
- Texts are functions per rule and alert kind in `TEXT["en"]`. German is a second key later.
- The `ProposalProvider` mapping agrees with the dataset labels on at least 90% of attack scenarios (tested). WP-17 measures it exactly.
- Evidence: 50 alerts, 5 events per alert, 32 KiB max; log-derived fields are redacted, capped and listed as untrusted.
- A failing triager marks the incident triaged with no result (not retried every run), logs ids only, and never blocks the pipeline.
- Playbook ids live in `app/respond/playbooks.py`. A test keeps them equal to the dataset's `Playbook` labels.
