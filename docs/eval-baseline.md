# Eval baseline (WP-17)

Triager `rules/1` on dataset 1.2.0 (30 attack, 36 benign scenarios), recorded
2026-12-07 (first recorded 2026-11-29 on 1.1.0). Reproduce with:

```
cd backend && TEST_DATABASE_URL=postgresql://postgres:test-only@127.0.0.1:55432/postgres \
  uv run python ../eval/run_eval.py --triager rules
```

| Metric | Baseline | CI threshold |
|--------|---------:|-------------:|
| Incident recall | 100 % | 100 % |
| Scenario detection rate | 100 % | 100 % |
| False positive rate (benign scenarios with any incident) | 5.6 % | ≤ 5.56 % |
| Severity accuracy (exact) | 100 % | 100 % |
| Severity within one level | 100 % | 100 % |
| Playbook accuracy | 100 % | 100 % |
| Runtime (whole dataset, one dev machine) | 21 s total, 320 ms mean, 921 ms p95 | p95 ≤ 5 s |

Per rule, all 12 rules have 100 % recall. The slow brute force `atk-030` was a
known gap on 1.1.0 until R01 got its hour and day counts (attack simulation
finding F4, docs/attack-scenarios.md). R05 and R10 each have one false positive, both known
(`ben-010` a package creating a system user with default settings, `ben-024` a
reboot that stops rsyslog).

## What the baseline does not tell you

- The dataset was written alongside the rules, so these numbers are an upper
  bound. Real pilot data (M6) will be lower; add every real miss as a scenario.
- Severity and playbook accuracy are only scored on incidents that were found.
- Labels give the severity *after* triage. With no enrichment data in the eval,
  severity adjustments (critical server, Tor exit) are not exercised; they are
  covered by unit tests.

## How it is scored

See `backend/app/evalset/score.py` for the definitions. In short: an expected
incident is found when a single incident contains all of its rules; known gaps
and known false positives are scored like everything else. Every scenario
runs in its own tenant in a scratch database that is dropped afterwards.

## Changing the numbers

- `--rules '{"R01": {"attempts": 200}}'` replays with rule settings overridden.
  For example, raising R01's thresholds drops recall to 80 %.
- `--triager module:Class` scores any `Triager`. A future AI triager must beat
  this table on the same dataset version.
- CI runs `--check` and fails when a metric drops below `eval/thresholds.json`.
  When scores improve, raise the thresholds and update this table. Lowering one
  needs a reason in the commit message.
