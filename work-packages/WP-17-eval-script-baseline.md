# WP-17 Eval script and baseline
Milestone: M3 · Depends on: WP-14, WP-16 · Size: S

## Goal
A repeatable score for detection and triage quality, so tuning is measured and a future AI has a baseline to beat.

## Deliverables
- `eval/run_eval.py --triager rules`: runs scenarios through the real pipeline and scores incident detection, severity accuracy, false-positive rate, playbook correctness, runtime
- Report output (JSON + readable summary)
- Baseline numbers saved in `/docs/eval-baseline.md`
- Works with any `Triager` implementation

## Acceptance criteria
- One command reproduces the report
- Changing a rule threshold visibly changes the scores
- CI runs the eval and fails if scores drop below recorded thresholds

## Out of scope
LLM evaluation (WP-28).

## Decisions (2026-11-29)
- Scoring is pure code (`app/evalset/score.py`) over replay outcomes; the runner uses a scratch database per run, and each scenario's transaction is rolled back.
- Known gaps and known false positives count against the score. The labels are ground truth.
- An expected incident is found only when one incident contains all its rules, so splitting an attack into separate incidents is a miss.
- Thresholds equal the baseline because the pipeline is deterministic; only runtime has slack.
- The eval found a real bug: R08 `not_in_sudoers` (for example `www-data` trying sudo) mapped to `investigate` instead of `contain_execution`. Fixed in the mapper and the triager text.
- CI runs the eval after pytest and uploads the JSON report.
