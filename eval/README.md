# Eval

Labeled scenarios for measuring detection and triage quality (WP-14), and the
scoring script (WP-17). The rule-based triager is the baseline any future AI
triager must beat.

## Dataset

`scenarios/` holds one JSON file per scenario plus:

- `manifest.json`: `dataset_version` (semver), `schema_version`, a SHA-256 over
  all scenario files, counts and the list of ids;
- `scenario.schema.json`: JSON Schema exported from
  `backend/app/evalset/schema.py`, the source of truth.

Version 1.2.0 has 66 synthetic scenarios: 30 attacks (single techniques up to a
full account takeover chain) and 36 benign or noisy ones (typos, monitoring,
unattended upgrades, reboots, onboarding, vendor installers, CI deploys). Every
rule R01–R12 has at least one attack and one benign scenario.

All data is synthetic: addresses are RFC 5737 documentation ranges, names are
made up, and the lines follow the recorded Debian/Ubuntu formats in
`fixtures/linux/`. **Never put customer data here.**

## Generating

Scenarios are generated, not hand-edited:

```
cd backend && uv run python ../eval/generate.py          # writes eval/scenarios/
cd backend && uv run python ../eval/generate.py --check  # fails if files are stale
```

The generator is deterministic (fixed start time, randomness seeded per
scenario id), and a test checks that the files on disk are exactly what it
writes. To add a scenario, add a function decorated with `@scenario(...)` in
`generate.py`, regenerate, and bump `DATASET_VERSION`. Bump the minor version
for new scenarios, the major version for changed labels.

## Scenario format (schema version 1)

```json
{
 "schema_version": 1,
 "id": "atk-004-spray-then-login",           // atk-* malicious, ben-* benign
 "title": "...", "description": "...",
 "tags": ["ssh", "takeover"],                // known-fp / known-gap, see below
 "source": "synthetic",                      // or "pilot" (WP-27)
 "start": "2026-11-02T10:00:00+00:00",
 "servers": ["web-1"],                       // logical names; replay enrolls them
 "tenant_config": {"rules": {"R03": {...}}}, // per-tenant tuning, optional
 "events": [
  {"server": "web-1", "offset_s": 0.0, "line": "<38>1 2026-11-02T10:00:00... sshd 4242 - -  Failed password ..."},
  {"server": "web-1", "offset_s": 1200.0, "action": "silence_check"}
 ],
 "labels": {
  "verdict": "malicious",                    // or "benign"
  "expected_rules": ["R01", "R02"],
  "exercises": [],                           // benign: rules whose ground it treads on
  "incidents": [{"rules": ["R01", "R02"], "severity": "high", "playbook": "account_takeover"}],
  "severity": "high",                        // of the most severe incident
  "playbook": "account_takeover",
  "notes": "",
  "labeled_by": "generator",                 // or "analyst:<id>"
  "labeled_at": "2026-11-29"
 }
}
```

`offset_s` is when Bastion receives the line, and the line keeps its own
timestamp. `silence_check` runs Bastion's silence check at that moment, which
is how a server going quiet is expressed.

Playbook ids are provisional (from PLAN.md's action table): `block_ip`,
`account_takeover`, `lock_user`, `remove_ssh_key`, `remove_persistence`,
`contain_execution`, `investigate`. WP-18 owns the catalog and must keep these
ids or migrate the dataset.

## Labels are ground truth

Labels say what a perfect detector would report, not what today's rules do.
Where the rules disagree, the scenario is tagged:

- `known-fp`: benign, but a rule fires (e.g. every reboot stops rsyslog → R10);
- `known-gap`: malicious, but missed (none at the moment: the slow brute force
  atk-030 was one until R01 got its hour and day counts).

`backend/tests/test_evalset.py` replays every scenario through the real
pipeline (store → normalize → detect → group, each scenario in its own tenant)
and requires untagged scenarios to match their labels exactly. It also requires
the tags to stay true, so fixing a gap means removing its tag. The replay found
a real bug while the dataset was built: R11 missed arch-qualified package names
(`nmap:amd64`).

## Analyst feedback (WP-23, WP-27)

Feedback exported from the product uses the same `labels` object. A true
positive becomes `verdict: malicious` with the analyst's severity and chosen
playbook, a false positive becomes `verdict: benign` with the rules that fired
in `exercises`, and `labeled_by: analyst:<id>` and `source: pilot` are set.
Pilot scenarios carry redacted lines only.

How to get the file: Settings → Labeled incidents → Download (admin), or
`GET /eval/export[?since=…]`. The response is
`{exported_at, schema_version, scenarios, skipped}`; each scenario is checked
against `app/evalset/schema.py` before it is written, so a file that downloads
replays with `run_eval.py`. Ids look like `atk-NNN-pilot-<8 hex>` (or `ben-…`),
stable for the same incident. Redaction (`app/evalset/export.py`): server names
become `srv-N`, account names `user-N` (well-known system accounts such as
`root` stay), public addresses come from 203.0.113.0/24 and 198.51.100.0/24,
private ones from 10.99.0.0/16, IPv6 from 2001:db8::/32, e-mail addresses,
host names and key fingerprints get placeholders. The mapping is per scenario,
so the same address stays the same within one incident and cannot be joined
across incidents. Incidents without stored raw lines are listed in `skipped`
with a reason. Check the file before it leaves the customer: redaction covers
the known fields, free text in a log message may still name something.

## Scoring (WP-17)

`cd backend && uv run python ../eval/run_eval.py --triager rules` replays every
scenario through the real pipeline in a scratch database and prints the scores.
Options: `--json report.json`, `--only atk-0`, `--rules '{"R01": {"attempts": 40}}'`,
`--triager module:Class`, `--check`, which compares against `thresholds.json`
(CI runs this). The baseline is in `docs/eval-baseline.md`.
