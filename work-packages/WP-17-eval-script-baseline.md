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
