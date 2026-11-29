# WP-14 Synthetic eval dataset
Milestone: M2 · Depends on: WP-08 (parallel to WP-10 to WP-12) · Size: M

## Goal
A labeled set of attack and benign scenarios to measure detection and triage quality, now and for a future AI.

## Deliverables
- `/eval/scenarios/`: scenario files (event sequences + expected rules/incidents + expected severity + expected playbook), at least 60 scenarios: ~25 attack chains, ~35 benign/noisy
- Generator script for reproducible synthetic Debian/Ubuntu log events (no real customer data), reusing the WP-06 fixture formats
- Schema and README for adding scenarios
- Label format compatible with analyst feedback exported later from the product

## Acceptance criteria
- Scenarios load and validate against the schema
- Each of the 12 rules is covered by at least one attack and one benign scenario
- Dataset is versioned

## Out of scope
Scoring script (WP-17).
