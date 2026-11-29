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
