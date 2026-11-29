# WP-25 Security review and threat model
Milestone: M6 · Depends on: WP-23, WP-24 · Size: M

## Goal
Make sure a tool that receives every server's logs and can run actions on customer servers is itself hard to attack.

## Deliverables
- Threat model document (assets, trust boundaries, attackers, mitigations), including: stolen admin session, malicious or forged log content from a compromised server, log floods against the receiver, stolen CA or executor SSH keys, compromised Bastion host, abuse of the executor and of `bastion-action`
- Review of authz, injection (SQL, command, template), SSRF, deserialization, secrets handling, file handling, TLS receiver parsing and limits
- Dependency audit (pip-audit, npm audit) and pinned versions; container hardening (non-root, minimal images, read-only FS where possible)
- Security tests added for findings
- Findings log with severity and status; all high/critical fixed

## Acceptance criteria
- No open high or critical findings
- Executor cannot be triggered without an approved, policy-checked record (tested)
- Documentation of every server-side privilege (bastion account, sudo rules, installed files) matches what the code and server-kit actually use

## Out of scope
External pentest (recommended before wider sale; budget separately).
