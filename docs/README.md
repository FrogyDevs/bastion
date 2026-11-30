# Docs

Architecture, data model, server-side privileges and runbooks.

- [audit-log.md](audit-log.md): append-only audit log and event types
- [data-model.md](data-model.md): ids, timestamps, tenancy
- [server-enrollment.md](server-enrollment.md): enrolling a Linux server, server-side config
- [receiver.md](receiver.md), [raw-events.md](raw-events.md), [events.md](events.md): ingestion and normalization
- [detection.md](detection.md), [rules/](rules/): detection engine and rules R01–R12
- [enrichment.md](enrichment.md): offline geo, IP lists, server and user context
- [incidents.md](incidents.md): grouping alerts into incidents, lifecycle
- [triage.md](triage.md): triage results, rule-based severity, playbook suggestion, evidence bundle
- [eval-baseline.md](eval-baseline.md): eval scores of the rule-based triager and CI thresholds
- [response.md](response.md): action catalog, playbooks, policy engine, tenant response settings
- [permissions.md](permissions.md): every server-side privilege of the bastion account and why
- [approvals.md](approvals.md): proposal states, who approves, expiry, second approval
- [api.md](api.md): REST API, admin login (password + TOTP), sessions, roles, errors
- [executor.md](executor.md): running approved actions over SSH, undo, dry-run, results
- [runbooks/response-test-vm.md](runbooks/response-test-vm.md): manual checklist for a dedicated test VM
