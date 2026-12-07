# Detection engine

Code: `backend/app/detect/` (`base.py` types, `engine.py` runner, `rules/` one
file per rule, `testing.py` test helpers). Rules read normalized `events`
(docs/events.md) and produce `alerts`. No AI is involved.

## How a run works

The worker runs the engine every 30 s (`WORKER_DETECT_INTERVAL_S`). Per tenant
and enabled rule it:

1. loads the rule's event types received within the rule's `lookback`
   (default 15 min), oldest first, at most 50,000 rows;
2. calls `rule.evaluate(events, ctx)`, which returns `AlertDraft`s;
3. upserts them on `(tenant_id, rule_id, dedup_key)`. A finding seen again
   only updates the existing alert when it grew (later `last_seen`, more
   events, or higher severity). New alerts are audited as
   `detection.alert_created`.

Events are selected by receive time (our clock), so logs a server delivers late
from its disk queue are still evaluated, with their own timestamps. Rules that
keep a baseline or report only recent changes (R03, R04, R07, R09, R11) also
use the receive time (`arrived()` in `app/detect/base.py`) for both, so a line
root backdated by setting the clock back is still new to them (F6 of the
2026-12-06 attack simulation, docs/attack-scenarios.md).

**Idempotent:** the same events give the same dedup keys, so re-running adds
nothing. **Isolated:** each rule runs in a savepoint. If it raises, or its
drafts fail to store, that rule is rolled back and logged with its id (never
the exception text, which may contain log content), and the others carry on.

In the same transaction the worker then enriches new or grown alerts
([enrichment.md](enrichment.md)) and groups them into incidents
([incidents.md](incidents.md)).

## Writing a rule

```python
class MyRule(Rule):
    class Config(RuleConfig):          # per-tenant tunables with defaults
        threshold: int = 10

    id = "R01"
    name = "SSH brute force"
    description = "..."
    mitre = ("T1110.001",)
    default_severity = Severity.MEDIUM
    config_model = Config
    event_types = frozenset({"ssh_login"})
    lookback = timedelta(minutes=30)

    def evaluate(self, events, ctx):
        cfg = self.config(ctx)
        ...
        return [AlertDraft(dedup_key=..., title=..., first_seen=..., last_seen=...,
                           entities={"src_ip": ip, "users": [...]}, evidence=[e.id, ...])]
```

- `outcomes` (optional) limits the events to those outcomes, e.g. `{"success"}`
  for rules with long lookbacks. Over the event limit the newest events are kept.
- `dedup_key` identifies "the same finding". For windowed rules use the entity
  plus `bucket(time, window)` so each window gives one alert that grows. For
  single events use `f"event:{e.id}"`.
- `severity` on a draft is optional (e.g. escalate for large counts). Order of
  precedence: tenant override, draft, rule default.
- Titles go through `display()` (printable characters, capped). Entities and
  evidence are stored as data and never executed or interpolated into
  commands.
- Register the rule in `app/detect/rules/__init__.py` (`ALL_RULES`).
- Tests use `app.detect.testing.event()` and `run_rule()`, which behave like the
  engine without a database. Every rule needs true-positive and benign cases and
  a page in `docs/rules/`.

## Per-tenant configuration

The tenant setting `rules` holds overrides per rule id:
`{"R01": {"attempts": 20}, "R10": {"enabled": false, "severity": "high"}}`.
Every rule accepts `enabled` and `severity`, plus its own fields. Overrides are
validated against the rule's config model (unknown keys rejected). An invalid
stored override is logged and the rule runs with its defaults.

```
python -m app.cli rules list --tenant <slug>
python -m app.cli rules set --tenant <slug> --rule R10 --config '{"enabled": false}'
python -m app.cli alerts list --tenant <slug>
```

`rules set` replaces that rule's override and is audited as `settings.changed`.

## alerts table

| Column | |
|---|---|
| `rule_id`, `rule_version` | which rule (and version) found it |
| `dedup_key` | stable identity of the finding (long keys are hashed) |
| `severity` | `low` < `medium` < `high` < `critical` |
| `status` | `open` / `closed` (incident handling in WP-13) |
| `title` | sanitized display text |
| `server_id` | set when the finding is about one server |
| `first_seen`, `last_seen`, `event_count` | event time range and count |
| `entities` | users, IPs, servers involved (JSON) |
| `evidence_event_ids` | up to 100 event ids |

## Rules

| Id | Name | Doc |
|---|---|---|
| R00 | Logging stopped (retired in WP-12, see R10) | [rules/R00-logging-stopped.md](rules/R00-logging-stopped.md) |
| R01 | SSH brute force / password spray | [rules/R01-ssh-brute-force.md](rules/R01-ssh-brute-force.md) |
| R02 | SSH login after repeated failures | [rules/R02-success-after-failures.md](rules/R02-success-after-failures.md) |
| R03 | Root, service or disabled account login | [rules/R03-privileged-login.md](rules/R03-privileged-login.md) |
| R04 | SSH login from a new network | [rules/R04-new-source.md](rules/R04-new-source.md) |
| R05 | New local user or second UID 0 account | [rules/R05-new-user.md](rules/R05-new-user.md) |
| R06 | Admin group membership or sudoers change | [rules/R06-admin-rights.md](rules/R06-admin-rights.md) |
| R07 | SSH authorized key changed or unknown key used | [rules/R07-ssh-keys.md](rules/R07-ssh-keys.md) |
| R08 | Suspicious privilege use | [rules/R08-privilege-misuse.md](rules/R08-privilege-misuse.md) |
| R09 | New or changed systemd unit or cron job | [rules/R09-persistence.md](rules/R09-persistence.md) |
| R10 | Logging stopped, logs tampered with, or server silent | [rules/R10-defense-evasion.md](rules/R10-defense-evasion.md) |
| R11 | Unusual package change or offensive tooling | [rules/R11-packages.md](rules/R11-packages.md) |
| R12 | Suspicious command execution | [rules/R12-suspicious-exec.md](rules/R12-suspicious-exec.md) |

Alerts are grouped into incidents after each detection run: see [incidents.md](incidents.md).
