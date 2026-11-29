"""Score detection and triage on the labeled dataset (WP-17).

    cd backend && uv run python ../eval/run_eval.py --triager rules
    cd backend && uv run python ../eval/run_eval.py --triager rules --check      # CI gate
    cd backend && uv run python ../eval/run_eval.py --triager mypkg.mod:MyTriager
    cd backend && uv run python ../eval/run_eval.py --rules '{"R01": {"attempts": 40}}'

Needs a PostgreSQL admin URL (EVAL_DATABASE_URL, else TEST_DATABASE_URL). It
creates a scratch database, runs every scenario through the real pipeline in
its own tenant, drops the database, and prints the report. With --json it also
writes the full report. --check compares against eval/thresholds.json and exits 1
when a score drops below (or runtime rises above) a recorded threshold.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.evalset.loader import load_dataset
from app.evalset.runner import load_triager, run_all, scratch_database
from app.evalset.score import check, render, score_scenario, summarize

EVAL_DIR = Path(__file__).resolve().parent


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--triager", default="rules", help="'rules' or 'module:Class'")
    p.add_argument("--scenarios", type=Path, default=EVAL_DIR / "scenarios")
    p.add_argument("--only", action="append", default=[], help="scenario id prefix (repeatable)")
    p.add_argument("--rules", default=None, help="JSON rule overrides for every scenario")
    p.add_argument("--json", type=Path, default=None, help="write the full report here")
    p.add_argument("--check", action="store_true", help="fail if below eval/thresholds.json")
    p.add_argument("--thresholds", type=Path, default=EVAL_DIR / "thresholds.json")
    args = p.parse_args(argv)

    admin_url = os.environ.get("EVAL_DATABASE_URL") or os.environ.get("TEST_DATABASE_URL")
    if not admin_url:
        print("set EVAL_DATABASE_URL (or TEST_DATABASE_URL) to a PostgreSQL admin URL",
              file=sys.stderr)  # fmt: skip
        return 2
    overrides = json.loads(args.rules) if args.rules else None
    if overrides is not None and not isinstance(overrides, dict):
        print("--rules must be a JSON object like {\"R01\": {\"attempts\": 40}}", file=sys.stderr)
        return 2
    if args.check and (args.only or overrides):
        print("--check needs the full dataset without overrides", file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.ERROR)  # the pipeline's own logs are noise here

    dataset = load_dataset(args.scenarios)
    scenarios = [s for s in dataset.scenarios
                 if not args.only or any(s.id.startswith(o) for o in args.only)]  # fmt: skip
    triager = load_triager(args.triager)
    with scratch_database(admin_url) as engine:
        outcomes = run_all(engine, scenarios, triager, overrides)
    report = summarize([score_scenario(o) for o in outcomes])
    report.update(
        triager=f"{triager.name}/{triager.version}",
        dataset_version=dataset.version,
        rule_overrides=overrides or {},
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
    )
    print(render(report))
    if args.json:
        args.json.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    if args.check:
        thresholds = json.loads(args.thresholds.read_text(encoding="utf-8"))
        failed = check(report, thresholds)
        if failed:
            print("\nFAILED thresholds:\n  " + "\n  ".join(failed), file=sys.stderr)
            return 1
        print(f"\nall thresholds met ({args.thresholds.name})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
