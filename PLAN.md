# PLAN.md — Bastion

## 1. Vision
An on-prem SOC for KMUs that watches their **Linux servers**, finds attacks with deterministic rules, explains them in plain language using templates, and lets an admin approve one-click responses. **Version 1 has no AI.** The architecture reserves clean extension points so a local LLM can be added later for better triage, summaries and playbook selection.

**Target customer:** KMU (10–250 employees) that runs its own Linux servers (on-prem or VPS: web, mail, file, database, application servers) and has no dedicated security team; MSPs managing several customers later.

## 2. Decisions made
| Topic | Decision |
|---|---|
| Data source | Linux servers, **Debian and Ubuntu** in v1 (system and auth logs, optional auditd) |
| Collection | **Agentless forwarding:** servers send logs with rsyslog over TLS (RFC 5425) with mutual TLS to the Bastion receiver. No Bastion software on the servers, no inbound access needed for monitoring |
| Server identity | Each server gets a client certificate from the Bastion internal CA at enrollment. Tenant and server identity come **only** from the certificate, never from log content |
| Response delivery | **SSH with forced commands:** a dedicated `bastion` account whose key may run only the fixed action script `bastion-action`; host keys pinned at enrollment; response off by default per tenant |
| Autonomy | Approve-then-act (system proposes, human approves, system executes, all audited) |
| Deployment | Docker Compose on one on-prem server (no GPU needed in v1) |
| Stack | Python (FastAPI) + React/TypeScript + PostgreSQL |
| AI | **None in v1.** Reserved extension points for a local LLM (see section 7) |

## 3. Scope
### In scope (v1)
- Enroll one or more Linux servers per tenant: issue a client certificate, generate the rsyslog (and optional auditd) config, test the connection, revoke
- Ingest: sshd and PAM authentication, sudo/su, account and group changes, cron and systemd unit changes, apt/dpkg history, firewall (ufw/nftables) logs, optional auditd (exec, file watches on `/etc/passwd`, `/etc/sudoers*`, `authorized_keys`)
- Server health: last-seen per server, alert when a server stops sending logs
- Deterministic detection rules (section 5)
- Incident grouping (related alerts per user, source IP or server within a time window)
- Rule-based triage: severity from rule logic, templated plain-language summary, evidence list, suggested playbook
- Response actions with approval (section 6)
- Web UI: incident list, incident detail, approve/reject, audit log, servers and settings, analyst feedback buttons ("true positive" / "false positive")
- Email notifications for new high-severity incidents
- Append-only audit log
- Docker Compose install, English UI first (German later)

### Out of scope (v1)
- Any LLM or ML component
- Bastion agents on servers, EDR, network sensors, Windows, macOS, other distributions (RHEL family, SUSE, Alpine), cloud platforms, Microsoft 365
- Fully autonomous response
- RBAC beyond admin/viewer; billing; MSP portal; compliance reports; mobile app

## 4. Architecture
```
Linux servers (rsyslog, TLS + client cert) --> syslog receiver (mTLS) --> raw events (Postgres)
                                                                              |
                                                        parsers + normalization (per log source)
                                                                              |
                                                                 detection engine (rules)
                                                                              |
                                                                   alerts -> incidents
                                                                              |
                                               enrichment (geo/IP lists, server and user context)
                                                                              |
                                 Triager interface  <-- RuleBasedTriager (v1)
                                                    <-- LLMTriager (future, same interface)
                                                                              |
                                 ProposalProvider   <-- rule->playbook mapping (v1)
                                                    <-- LLM playbook picker (future)
                                                                              |
                                                       policy engine -> pending approval (UI)
                                                                              |
            human approves -> executor (SSH, forced command bastion-action on the server) -> audit log
```

**Trust model for logs:** a compromised server can send forged or misleading log lines. The receiver authenticates *which* server is talking (mTLS), but log *content* is always untrusted input: it can never change tenant or server identity, and it can never trigger an action without the policy engine and a human.

## 5. Detection rules (v1 set)
1. SSH brute force / password spray (many failures from one IP, or one IP across many users or servers)
2. Successful login after repeated failures from the same source
3. Root login over SSH, or login by a disabled/system account
4. Login from a new source IP or country for a user (anomalous source)
5. New local user, or a second UID 0 account
6. User added to `sudo`/admin group, or sudoers changed
7. SSH `authorized_keys` changed (auditd file watch, or key-based login with an unknown key)
8. Suspicious privilege use (sudo/su failures, "user NOT in sudoers", sudo to an interactive shell)
9. Persistence: new or changed systemd unit or cron job
10. Defense evasion: logs cleared or truncated, rsyslog/auditd stopped, or a server silent beyond its threshold
11. Package installed or removed outside the usual pattern, or known offensive tooling installed
12. Suspicious command execution (auditd): download-and-execute (`curl | sh`), reverse-shell patterns, binaries run from `/tmp` or `/dev/shm`

Each rule: ID, MITRE ATT&CK mapping, tunable per-tenant thresholds, unit tests with sample events. Rules 7 and 12 need auditd; without it they degrade (rule 7 falls back to key fingerprints in sshd logs) and the UI says so.

## 6. Response actions (v1 set, all need approval)
| Action | Undo | Notes |
|---|---|---|
| Block source IP (nftables set with timeout) | Remove entry | Low risk; never blocks Bastion or configured admin IPs |
| Kill a user's sessions | n/a | Low risk |
| Lock user account (`usermod -L` + expire) | Unlock | Blocked for protected accounts (break-glass, `bastion`) |
| Remove an SSH authorized key | Restore stored key line | Store before delete |
| Disable a systemd unit / remove a cron entry | Restore stored unit or cron line | Store before change |
| Quarantine host (allow only SOC and admin IPs) | Remove quarantine | Optional, late in v1; high risk, needs confirmation |

Delivery: the executor connects as `bastion` with a per-tenant key. `authorized_keys` pins `command="/usr/local/sbin/bastion-action",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,from="<SOC IP>"`. `bastion-action` accepts only the action IDs above with strictly validated arguments (no shell, no free text), and sudo rules allow only the exact commands it needs. It is installed only when the customer enables response.

Playbooks (code): fixed mapping from rule to suggested actions, e.g. rule 2 → block IP + kill sessions + lock account.
Policy engine (code): protected accounts and IPs, max actions per hour, action must target an entity (user, IP, server) in the incident, dry-run mode.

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
### M0 — Foundations (week 1) — done
- [x] Repo, CLAUDE.md, lint/type/test tooling, CI
- [x] Docker Compose skeleton (api, worker, db, ui)
- [x] Config, logging, tenancy model, Alembic migrations
- [x] Append-only audit log module
### M1 — Linux log ingestion (weeks 2–3) — done
- [x] Server enrollment: internal CA, client certificates, generated rsyslog/auditd config, revoke
- [x] Syslog TLS receiver (mTLS, RFC 5425 framing) + recorded Debian/Ubuntu fixtures and a replay tool
- [x] Raw event storage, server last-seen/health, parsers per log source
- [x] Event normalization schema, dedup, retention setting
### M2 — Detection engine (weeks 3–5) — done
- [x] Rule engine + first rules with tests
- [x] Alerts → incident grouping
- [x] Remaining rules, per-tenant thresholds
- [x] Synthetic attack + benign dataset in `/eval`
### M3 — Triage, enrichment and AI seams (weeks 5–6)
- [x] `Triager` and `ProposalProvider` interfaces, `TriageResult` schema
- [x] `RuleBasedTriager`: severity logic, templated summaries, evidence builder with redaction
- [x] Offline enrichment: geo, known-bad/VPN/hosting IP lists, server and user context
- [x] Eval script scoring the rule-based triager (baseline numbers recorded)
### M4 — Response and approval (weeks 6–8)
- [x] Playbooks and policy engine + tests
- [x] SSH executor and server-side `bastion-action` script, undo, dry-run mode
- [x] Approval workflow and audit trail
### M5 — UI (weeks 7–9, overlaps)
- [x] Incident list/detail, approve/reject, audit log view, servers and tenant settings
- [x] True/false-positive feedback buttons
- [ ] Email notifications
- [ ] Admin login with TOTP (done in WP-21), HTTPS via reverse proxy (open, WP-26)
### M6 — Hardening and pilot (weeks 9–13)
- [ ] Security review of own code (authz, injection, SSRF, secrets, receiver hardening, dependency audit)
- [ ] Threat model, server-side privileges documentation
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
- Setup under 1 hour by a non-expert following the guide (Bastion plus the first server)
- False-positive incidents under 20% of incidents (tune from there)
- Admins approve at least 70% of proposed actions
- Zero unintended actions on real servers
- At least 100 labeled incidents collected for a possible AI evaluation

## 10. Hardware (v1)
One small server or VM: 4+ cores, 16 GB RAM, 200 GB disk, sized for roughly 50 monitored servers (log volume drives disk; see the sizing doc in WP-26). No GPU. Optional AI later: a small CPU model needs roughly 16–32 GB RAM; larger models need a shared or on-prem GPU node (16–24 GB VRAM).

## 11. Risks
| Risk | Mitigation |
|---|---|
| False positives annoy admins | Per-tenant tuning, feedback buttons, eval set, conservative defaults |
| Wrong automatic action | Approve-then-act, protected accounts and IPs, undo, dry-run |
| Rules miss novel attacks | Optional auditd for exec visibility, add rules from pilot findings; AI later as an extra layer |
| Compromised server forges or floods logs | mTLS server identity, content treated as untrusted, per-server rate limits and size caps, silence detection |
| Attacker stops log forwarding | Rule 10 (server silent / logging stopped), rsyslog disk-assisted queues for outages |
| Stolen executor SSH key | Forced command + `from=` restriction, per-tenant keys encrypted at rest, response off by default, short sudo allowlist |
| Log format differences across Debian/Ubuntu versions | Parsers tested against fixtures from each supported release; unknown lines kept raw, never dropped silently |
| Log volume on busy servers | Forward only needed facilities/programs, size caps, retention per tenant |
| Rule-only product looks like many existing tools | Niche focus: Swiss/EU KMUs, on-prem privacy, plain-language German UI, approve-then-act |
| Liability / trust | Clear docs and terms, audit log, read-only pilot first, legal review before selling |
| AI added as an afterthought | Interfaces, schemas and feedback data are built in v1 |

## 12. Open questions
- Product name and licensing model (subscription, per server, per tenant)?
- UI and report languages: EN/DE first?
- Supported releases: Debian 12/13 and Ubuntu 22.04/24.04 LTS (and 26.04)?
- Test servers: which VMs do we use for live enrollment and response tests?
- How are servers that can't reach the Bastion host directly handled (NAT, other sites)? Relay or VPN guidance?
- MSP multi-tenant support early or after the first pilot?
- Legal: data processing agreement, Swiss nDSG/GDPR review, liability terms.
