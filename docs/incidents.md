# Incidents (WP-13)

Related alerts become one incident, so an admin sees one story ("brute force →
login → new sudoer → new cron job") instead of four alerts. Grouping is
deterministic code in `backend/app/detect/incidents.py` and runs in the worker
right after each detection pass, in the same transaction.

## Data

`incidents`: tenant_id, title, severity, base_severity (highest alert severity
before escalation), status, entities (`users`, `src_ips`, `servers`, `rules`),
stages, first_seen, last_seen, alert_count. Each alert points to its incident
through `alerts.incident_id` (NULL until grouped). Migration `0007`.

## Grouping

Each alert gets link keys from its entities:

| Key | Links | Window |
|---|---|---|
| `ip:<src_ip>` | same source address, any server of the tenant | `window_hours` (24) |
| `user:<server>:<user>` | same account (`user` or `by_user`) on the same server | `window_hours` (24) |
| `server:<server>` | same server, for alerts without user or address (silence, package timing) | `server_window_minutes` (120; 0 disables) |

Accounts that R01 only *tried* (`users`) and sudo's `run_as` are not keys:
they are targets, not who acted.

Ungrouped alerts are taken oldest first (`first_seen`, then id). Each joins the
oldest **open** incident (new or investigating) that shares a key within that
key's window and whose first alert is within `max_span_hours` (72). If nothing
matches, it opens a new incident. Incidents are never merged, and resolved or
false-positive incidents take no new alerts: an attacker who comes back gets a
new incident. Shuffled input gives the same groups (tested).

## Severity and stages

Each rule maps to one attack stage (MITRE ATT&CK tactic): R01 credential access;
R02–R04 initial access; R05, R07, R09 persistence; R06, R08 privilege
escalation; R10 defense evasion; R11, R12 execution.

Severity is the highest alert severity, raised:

- **+1** when the incident spans an entry stage (credential access, initial
  access) *and* a post-compromise stage (persistence, privilege escalation,
  defense evasion, execution);
- **+1** more when it spans four or more stages;

capped at critical. Escalated incidents are titled "Possible compromise of
<account>: <stages in order>". The account is the one most alerts are about,
falling back to the address or server. Otherwise the title is the most severe
alert's title plus "(+N related)".

## Idempotency

Alerts already in an incident are not regrouped. Each run recomputes open
incidents from their alerts (an alert the engine grew can raise severity or
last_seen), and an incident is written and audited only when it actually
changed. A second run over the same data changes nothing.

## Lifecycle

```
new ──► investigating ──► resolved
 │            │      └──► false_positive
 └────────────┴─────────► resolved / false_positive
resolved / false_positive ──► investigating   (reopen)
```

Every change is audited (`incident.status_changed`: from, to, note, actor).
Resolving or marking false positive closes the incident's alerts, and reopening
opens them again. Other transitions are refused.

## Config (setting `incidents`, per tenant)

`{"window_hours": 24, "server_window_minutes": 120, "max_span_hours": 72}`. An
invalid setting falls back to the defaults with a warning.

## CLI (until the UI, WP-22/23)

```
python -m app.cli incidents list   --tenant <slug>
python -m app.cli incidents show   --tenant <slug> --id <uuid>
python -m app.cli incidents status --tenant <slug> --id <uuid> --to investigating --note "..."
```

## Known limitations

- Two attacks linked by one shared key (e.g. the same admin account on the
  same server on one day) become one incident. Admins can mark the incident
  false positive. Splitting is not supported in v1.
- A long-running attack from one address is cut into incidents of at most 72
  hours.
- An alert that grows after its incident was resolved stays in the resolved
  incident.
