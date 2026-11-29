# Triage (WP-16)

After grouping, the worker rates and explains every new or changed incident
and stores the result on the incident (`incidents.triage`, `triaged_at`). When
grouping adds alerts or changes the incident, `triaged_at` is cleared and it is
triaged again. Every triage is audited as `incident.triaged` (triager, severity,
previous severity, playbook; never the log-derived text).

```
detect → enrich → group → triage
                           │  evidence.py  size-limited, redacted bundle
                           │  Triager       RuleBasedTriager (v1) | future local LLM
                           └▶ TriageResult  stored on the incident, shown in the UI
```

## TriageResult (schema version 1)

| Field | Meaning |
|-------|---------|
| `source` | `rules` (v1) or `llm` (later) |
| `triager` | name/version, e.g. `rules/1` |
| `severity` | low, medium, high, critical |
| `summary` | two sentences: what happened, where and when |
| `details` | one line per finding, plus address context and adjustments |
| `next_steps` | the suggested playbook first, then advice per attack stage |
| `evidence_refs` | the alerts and events it is based on |
| `suggested_playbook`, `playbook_reason` | from the `ProposalProvider` |
| `confidence` | `null` for rules |
| `language` | `en` (texts are keyed by language; German can be added in `TEXT`) |

Summaries quote log content (user names, commands). The UI must render them as
text, never as HTML.

## Rule-based severity

The triager starts from the incident's severity (the highest alert severity,
raised by grouping for multi-stage attacks) and makes at most one adjustment
based on offline enrichment:

- **up one level** if the incident is at least medium and a `critical` server is
  affected, or a login succeeded from an address on `known_bad` or `tor_exit`;
- **down one level** (never below low) if it happened in a maintenance window
  from an admin network and nothing ran (no execution stage).

Each adjustment is stated in `details`.

## Playbook suggestion

`app/respond/proposals.py` defines the `ProposalProvider` protocol. v1's
`RulePlaybookMapper` maps each rule to a playbook (R06 and R08 by alert kind)
and picks the most decisive one: account_takeover, then contain_execution,
remove_persistence, remove_ssh_key, lock_user, block_ip, investigate. It only
suggests. WP-18 adds the actions, the policy engine checks them, and a human
approves them.

## Evidence bundle

`app/triage/evidence.py` builds what a triager may see. It is the same input
the UI evidence view uses and a future LLM would get:

- the incident's facts, up to 50 alerts (the most severe when there are more)
  and the newest 5 events per alert;
- every log-derived string is redacted (passwords, tokens, bearer and JWT values,
  URL credentials), stripped of control characters and capped (commands at 1 KiB,
  other fields at 512 characters). `entities` and `enrichment` are redacted by key;
- the fields that come from logs are listed in `untrusted_fields`, with a notice
  that they are data, never instructions;
- at most 32 KiB of JSON: events are dropped first, then the least severe
  alerts, and `truncated` is set.

## AI extension point

`Triager` (`app/triage/base.py`): `triage(incident, evidence) -> TriageResult`
must be deterministic, must not use the database or network, and never acts.
`AI_ENABLED` is read; in v1 it only logs that no AI triager exists and the
rules are used. No LLM dependency is allowed in v1, and a test enforces it.
WP-17 scores any `Triager` against the eval dataset.
