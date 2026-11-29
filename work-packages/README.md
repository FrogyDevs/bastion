# Work Packages — Bastion

Each work package (WP) is a self-contained unit: own goal, inputs, deliverables, acceptance criteria and out-of-scope list. Work on **one WP at a time**, in its own branch and Claude Code session.

## How to start a WP in Claude Code
> Read CLAUDE.md and PLAN.md, then read work-packages/WP-XX-*.md. Work only on this WP. Do not touch anything listed under "Out of scope". State your approach in a few lines first and wait for my OK. When done, run the acceptance checks, list what changed, and update the status below.

## Rules
- A WP is done only when every acceptance criterion passes (tests green, lint/types clean, docs updated).
- Dependencies must be done first. Parallel work is only allowed where "Depends on" allows it.
- If a WP needs a decision not covered by its file, stop and ask.
- Branch name: `wp-XX-short-name`. One PR per WP.

## Status legend
`[ ]` not started · `[~]` in progress · `[x]` done

## Index
### M0 Foundations
- [x] WP-01 Repo and tooling (S)
- [x] WP-02 Docker Compose, config and logging (S)
- [x] WP-03 Database, tenancy and migrations (M)
- [x] WP-04 Append-only audit log (S)
### M1 Linux log ingestion
- [x] WP-05 Server enrollment and internal CA (M)
- [x] WP-06 Syslog TLS receiver with fixtures and replay (M)
- [x] WP-07 Raw storage, log source parsers and server health (M)
- [x] WP-08 Event normalization, dedup and retention (M)
### M2 Detection
- [x] WP-09 Detection engine core (M)
- [x] WP-10 Rules A: authentication attacks (M)
- [x] WP-11 Rules B: accounts, keys and privilege (M)
- [x] WP-12 Rules C: persistence, defense evasion and execution (M)
- [x] WP-13 Alerts to incidents grouping (M)
- [x] WP-14 Synthetic eval dataset (M)
### M3 Triage
- [x] WP-15 Offline enrichment (S)
- [x] WP-16 Triage interfaces and rule-based triager (M)
- [ ] WP-17 Eval script and baseline (S)
### M4 Response
- [ ] WP-18 Playbooks and policy engine (M)
- [ ] WP-19 SSH action executor and bastion-action, with undo and dry-run (L)
- [ ] WP-20 Approval workflow (M)
### M5 Product surface
- [ ] WP-21 API layer and admin authentication (M)
- [ ] WP-22 UI: incidents and approvals (L)
- [ ] WP-23 UI: audit log, settings, feedback (M)
- [ ] WP-24 Email notifications (S)
### M6 Hardening and pilot
- [ ] WP-25 Security review and threat model (M)
- [ ] WP-26 Packaging, install guide, backup and upgrade (M)
- [ ] WP-27 Pilot (L)
### M7 Optional, after the pilot
- [ ] WP-28 Optional AI add-on (L, gated by go/no-go)

Sizes: S ≈ 1–2 days, M ≈ 3–5 days, L ≈ 1–2 weeks (with Claude Code and your review).

## Dependency overview
```
01 -> 02 -> 03 -> 04
03 -> 05 -> 06 -> 07 -> 08 -> 09 -> 10,11,12 -> 13
08 -> 14 (parallel with 10-12)
13 -> 15 -> 16 -> 17          (17 also needs 14)
16 -> 18 -> 19 -> 20          (19 also needs 05)
20 -> 21 -> 22 -> 23, 24
23 -> 25 -> 26 -> 27 -> 28
```
