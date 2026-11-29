# WP-18 Playbooks and policy engine
Milestone: M4 · Depends on: WP-16 · Size: M

## Goal
Define what the system may propose and what it may never do, in code.

## Deliverables
- Action catalog: id, parameters schema, required server-side privilege (exact sudo command), risk level, reversibility (undo or irreversible flag)
- Playbooks: fixed mapping from rule/incident type to ordered suggested actions
- `ProposalProvider` implementation using playbooks
- Policy engine: protected accounts and IPs (break-glass, `bastion`, SOC and admin IPs; configurable), action must target an entity (user, IP, server) in the incident, rate limits per hour, required confirmation for irreversible actions, dry-run mode, tenant-level "response enabled" switch (default off)
- Every decision (allowed/denied + reason) written to the audit log

## Acceptance criteria
- Tests: protected accounts are always denied; actions outside the incident are denied; rate limits hold
- Policy decisions are deterministic and explainable (reason string)
- No action can bypass the policy engine

## Out of scope
Actually running actions on servers (WP-19), approval UI (WP-20/22).
