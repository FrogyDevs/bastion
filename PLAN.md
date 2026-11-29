# PLAN.md — KMU-SOC

## 1. Vision
An on-prem SOC for KMUs that watches Microsoft 365 / Entra ID, finds attacks with deterministic rules, explains them in plain language using templates, and lets an admin approve one-click responses. **Version 1 has no AI.** The architecture reserves clean extension points so a local LLM can be added later for better triage, summaries and playbook selection.

**Target customer:** KMU (10–250 employees) on Microsoft 365 with no dedicated security team; MSPs managing several tenants later.

## 2. Decisions made
| Topic | Decision |
|---|---|
| First data source | Microsoft 365 / Entra ID (Graph API, audit and sign-in logs) |
| Autonomy | Approve-then-act (system proposes, human approves, system executes, all audited) |
| Deployment | Docker Compose on one on-prem server (no GPU needed in v1) |
| Stack | Python (FastAPI) + React/TypeScript + PostgreSQL |
| AI | **None in v1.** Reserved extension points for a local LLM (see section 7) |

## 3. Scope
### In scope (v1)
- Connect one or more M365 tenants (app registration, admin consent flow)
- Ingest: Entra sign-in logs, audit logs, risky users/sign-ins, mailbox rule changes, OAuth consents, role changes, file download activity
- Deterministic detection rules (section 5)
- Incident grouping (related alerts per user/time window)
- Rule-based triage: severity from rule logic, templated plain-language summary, evidence list, suggested playbook
- Response actions with approval (section 6)
- Web UI: incident list, incident detail, approve/reject, audit log, settings, analyst feedback buttons ("true positive" / "false positive")
- Email notifications for new high-severity incidents
- Append-only audit log
- Docker Compose install, English UI first (German later)

### Out of scope (v1)
- Any LLM or ML component
- Endpoint agents / EDR, network sensors, other cloud platforms
- Fully autonomous response
- RBAC beyond admin/viewer; billing; MSP portal; compliance reports; mobile app

## 4. Architecture
```
M365 / Graph API --> ingest workers --> normalized events (Postgres)
                                           |
                               detection engine (rules)
                                           |
                                   alerts -> incidents
                                           |
                    enrichment (geo/IP lists, user context)
                                           |
              Triager interface  <-- RuleBasedTriager (v1)
                                 <-- LLMTriager (future, same interface)
                                           |
              ProposalProvider   <-- rule->playbook mapping (v1)
                                 <-- LLM playbook picker (future)
                                           |
                    policy engine -> pending approval (UI)
                                           |
                     human approves -> executor (Graph) -> audit log
```

## 5. Detection rules (v1 set)
1. Impossible travel / anomalous sign-in location
2. Sign-in from new country or device after MFA change
3. MFA fatigue (many MFA prompts then success)
4. Password spray / brute force pattern
5. Legacy authentication use
6. New inbox rule forwarding or deleting mail (BEC indicator)
7. External mail forwarding enabled
8. Suspicious OAuth app consent (high-privilege scopes)
9. Admin role assignment or privileged change outside normal pattern
10. Mass file download or sharing spike
11. Entra ID Protection risky user/sign-in passthrough
12. MFA or Conditional Access policy weakened/disabled

Each rule: ID, MITRE ATT&CK mapping, tunable per-tenant thresholds, unit tests with sample events.

## 6. Response actions (v1 set, all need approval)
| Action | Undo | Notes |
|---|---|---|
| Revoke user sessions/tokens | n/a | Low risk |
| Disable user account | Re-enable | Blocked for protected accounts (break-glass) |
| Force password reset / MFA re-registration | n/a | Medium risk |
| Delete malicious inbox rule | Restore from stored rule JSON | Store before delete |
| Revoke OAuth app consent | Manual re-grant | Store grant details |
| Block IP via Conditional Access named location | Remove entry | Optional, late in v1 |

Playbooks (code): fixed mapping from rule to suggested actions, e.g. rule 6 → delete inbox rule + revoke sessions + reset password.
Policy engine (code): protected accounts, max actions per hour, action must target an account in the incident, dry-run mode.

## 7. AI-ready design (build the seams now, no AI code)
- **`Triager` protocol** (`app/triage/base.py`): `triage(incident, evidence) -> TriageResult`. v1 = `RuleBasedTriager`. Future `LLMTriager` implements the same protocol.
- **`TriageResult` schema (versioned):** `source` (rules|llm), `severity`, `summary`, `evidence_refs`, `suggested_playbook`, `confidence` (nullable). Stored in DB and shown in UI from day one.
- **Evidence builder** (`app/triage/evidence.py`): size-limited, redacted evidence bundle per incident. Used by the UI now, reusable as LLM input later. Log content marked as untrusted.
- **`ProposalProvider` protocol** (`app/respond/proposals.py`): v1 = rule→playbook mapping. Future LLM may choose only from the existing playbook list. All proposals still pass the policy engine and need approval.
- **Config flags** reserved: `AI_ENABLED=false`, `AI_ENDPOINT`, `AI_MODEL`. No model code, prompts or dependencies in v1.
- **Feedback data:** analyst true/false-positive labels and approve/reject decisions are stored from v1, so there is real labeled data to evaluate and tune a future model.
- **Eval harness** (`/eval`): labeled incidents + scoring script that runs against any `Triager`. The rule-based triager is the baseline an LLM must beat on accuracy, false positives and latency.
- **AI is the last step and always optional.** The product must stay fully useful without it, because many KMUs cannot afford a GPU. AI is a paid or opt-in add-on, never a requirement.
- **Future AI hardware tiers (decide after the pilot):**
  1. **No AI (default):** rules only, runs on any small server.
  2. **CPU-only small model (3–8B, 4-bit):** slower (tens of seconds per incident), fine for summaries and triage of the few incidents that matter, no GPU needed.
  3. **Shared AI node:** one GPU server (14–32B model) used by several tenants, hosted by an MSP or by you in Switzerland/EU, with a signed data processing agreement. Only for customers who accept it, and only with redacted evidence.
  4. **Customer GPU box:** for larger or regulated customers who want everything on-prem.
- **AI use (never direct execution):** alert grouping, plain-language summaries, severity re-rating and playbook selection from the existing list.

## 8. Milestones
### M0 — Foundations (week 1)
- [ ] Repo, CLAUDE.md, lint/type/test tooling, CI
- [ ] Docker Compose skeleton (api, worker, db, ui)
- [ ] Config, logging, tenancy model, Alembic migrations
- [ ] Append-only audit log module
### M1 — M365 ingestion (weeks 2–3)
- [ ] App registration guide + admin-consent flow
- [ ] Graph collectors: sign-ins, audit logs, risky users, mailbox rules
- [ ] Event normalization schema, dedup, retention setting
- [ ] Mock Graph client + recorded sample data
### M2 — Detection engine (weeks 3–5)
- [ ] Rule engine + first 6 rules with tests
- [ ] Alerts → incident grouping
- [ ] Remaining rules, per-tenant thresholds
- [ ] Synthetic attack + benign dataset in `/eval`
### M3 — Triage, enrichment and AI seams (weeks 5–6)
- [ ] `Triager` and `ProposalProvider` interfaces, `TriageResult` schema
- [ ] `RuleBasedTriager`: severity logic, templated summaries, evidence builder with redaction
- [ ] Offline enrichment: geo, known-bad/VPN/hosting IP lists, user context
- [ ] Eval script scoring the rule-based triager (baseline numbers recorded)
### M4 — Response and approval (weeks 6–8)
- [ ] Playbooks and policy engine + tests
- [ ] Executor with Graph actions, undo, dry-run mode
- [ ] Approval workflow and audit trail
### M5 — UI (weeks 7–9, overlaps)
- [ ] Incident list/detail, approve/reject, audit log view, tenant settings
- [ ] True/false-positive feedback buttons
- [ ] Email notifications
- [ ] Admin login with TOTP, HTTPS via reverse proxy
### M6 — Hardening and pilot (weeks 9–13)
- [ ] Security review of own code (authz, injection, SSRF, secrets, dependency audit)
- [ ] Threat model, permissions documentation
- [ ] Install guide, backup/restore, upgrade path
- [ ] Pilot with 1–2 friendly KMUs in read-only/propose mode
- [ ] Review pilot data: decide go/no-go and whether AI is worth adding

### Last step — M7 optional AI add-on (only after the pilot, and only if it pays off)
- [ ] Go/no-go: does pilot data show rules miss or mis-rank enough to justify AI?
- [ ] Add `llm` service and `LLMTriager` behind `AI_ENABLED` (off by default)
- [ ] Benchmark a CPU-friendly 3–8B model first, then 14B and 30B-class, against the rule-based baseline using pilot labels
- [ ] Support deployment tiers: CPU-only, shared AI node, customer GPU box
- [ ] Prompt-injection tests, schema-constrained output, automatic fallback to rules on timeout or invalid output
- [ ] Pricing: AI as an add-on tier

## 9. Pilot success criteria
- Setup under 1 hour by a non-expert following the guide
- False-positive incidents under 20% of incidents (tune from there)
- Admins approve at least 70% of proposed actions
- Zero unintended actions on real tenants
- At least 100 labeled incidents collected for a possible AI evaluation

## 10. Hardware (v1)
One small server or VM: 4+ cores, 16 GB RAM, 200 GB disk. No GPU. Optional AI later: a small CPU model needs roughly 16–32 GB RAM; larger models need a shared or on-prem GPU node (16–24 GB VRAM).

## 11. Risks
| Risk | Mitigation |
|---|---|
| False positives annoy admins | Per-tenant tuning, feedback buttons, eval set, conservative defaults |
| Wrong automatic action | Approve-then-act, protected accounts, undo, dry-run |
| Rules miss novel attacks | Pass through Microsoft's risk signals, add rules from pilot findings; AI later as an extra layer |
| Graph API limits/changes | Backoff, pagination, versioned collectors, recorded fixtures |
| Rule-only product looks like many existing tools | Niche focus: Swiss/EU KMUs, on-prem privacy, plain-language German UI, approve-then-act |
| Liability / trust | Clear docs and terms, audit log, read-only pilot first, legal review before selling |
| AI added as an afterthought | Interfaces, schemas and feedback data are built in v1 |

## 12. Open questions
- Product name and licensing model (subscription, per user, per tenant)?
- UI and report languages: EN/DE first?
- Do you have a Microsoft 365 developer/trial tenant for testing?
- MSP multi-tenant support early or after the first pilot?
- Legal: data processing agreement, Swiss nDSG/GDPR review, liability terms.
