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

## Decisions (2026-11-29)
- Catalog agreed with the user: block/unblock IP, lock/unlock user, kill sessions (irreversible), remove/restore SSH key, disable/restore cron file, disable/restore unit, isolate/release server. No file deletion, no PID kill, no package removal.
- Firewall actions use a dedicated nftables table `inet bastion` (user decision), never ufw or the customer's rules.
- Cron is handled per file (a user crontab or `/etc/cron.d/<name>`), because the crontab line content is not logged.
- Two evaluations: "propose" (stored on the incident, shown to the approver) and "execute" (the final gate). Confirmation, closed-incident and rate-limit checks apply to execute only.
- Response is off by default, and dry-run stays on until it is switched off separately. A broken setting falls back to off.
- Rate limits count allowed, non-dry-run execute decisions in the audit log over the last hour (10 per tenant, 5 per server, 1 isolation by default).
- `AllowedAction` can only be made by `PolicyEngine.authorize` (a module-private sentinel, plus a test that no other module constructs one). WP-19's executor accepts nothing else.
- Isolation is denied until the tenant's SOC networks are configured, so isolating a server can't cut Bastion off.
- Locking system accounts such as www-data is allowed (it affects logins, not services). Tenants can add them to the protected list.
