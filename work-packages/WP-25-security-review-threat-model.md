# WP-25 Security review and threat model
Milestone: M6 · Depends on: WP-23, WP-24 · Size: M

## Goal
Make sure a tool with admin power over customer tenants is itself hard to attack.

## Deliverables
- Threat model document (assets, trust boundaries, attackers, mitigations), including: stolen admin session, malicious log content, compromised host, abuse of the executor
- Review of authz, injection (SQL, command, template), SSRF, deserialization, secrets handling, file handling
- Dependency audit (pip-audit, npm audit) and pinned versions; container hardening (non-root, minimal images, read-only FS where possible)
- Security tests added for findings
- Findings log with severity and status; all high/critical fixed

## Acceptance criteria
- No open high or critical findings
- Executor cannot be triggered without an approved, policy-checked record (tested)
- Documentation of every Graph permission matches what the code actually uses

## Out of scope
External pentest (recommended before wider sale; budget separately).
