"""WP-17: eval scoring, runner and the CI gate."""

import json
import runpy
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine

from app.evalset.loader import load_dataset
from app.evalset.runner import load_triager, run_all
from app.evalset.score import (
    METRICS_MAX,
    METRICS_MIN,
    Outcome,
    SeenIncident,
    check,
    render,
    score_scenario,
    summarize,
)
from app.triage.rules import RuleBasedTriager
from app.triage.schema import TriageResult
from tests.pki import REPO_ROOT

DATASET = load_dataset(REPO_ROOT / "eval" / "scenarios")
BY_ID = {s.id: s for s in DATASET.scenarios}
THRESHOLDS = json.loads((REPO_ROOT / "eval" / "thresholds.json").read_text())


def _perfect(sid: str) -> Outcome:
    s = BY_ID[sid]
    incs = tuple(
        SeenIncident(frozenset(e.rules), e.severity.value, e.playbook) for e in s.labels.incidents
    )
    return Outcome(s, frozenset(r for e in s.labels.incidents for r in e.rules), incs, 0.1)


ATTACK = next(s.id for s in DATASET.scenarios if s.labels.verdict == "malicious")
BENIGN = next(s.id for s in DATASET.scenarios if s.labels.verdict == "benign")


# --- scoring (no database) -------------------------------------------------------------------
def test_perfect_outcomes_score_perfectly() -> None:
    report = summarize([score_scenario(_perfect(s.id)) for s in DATASET.scenarios])
    m = report["metrics"]
    for name in METRICS_MIN:
        assert m[name] == 1.0, name
    assert m["false_positive_rate"] == 0.0 and report["misses"] == []
    assert not check(report, THRESHOLDS)


def test_each_kind_of_mistake_costs_points() -> None:
    good = _perfect(ATTACK)
    one = good.incidents[0]
    wrong_sev = SeenIncident(
        one.rules, "low" if one.severity != "low" else "critical", one.playbook
    )
    wrong_pb = SeenIncident(
        one.rules, one.severity, "investigate" if one.playbook != "investigate" else "block_ip"
    )
    cases: dict[str, tuple[Outcome, str]] = {
        "missed": (Outcome(good.scenario, frozenset(), (), 0.1), "incident_recall"),
        "severity": (
            Outcome(good.scenario, good.fired_rules, (wrong_sev,), 0.1),
            "severity_accuracy",
        ),
        "playbook": (
            Outcome(good.scenario, good.fired_rules, (wrong_pb,), 0.1),
            "playbook_accuracy",
        ),
    }
    for label, (outcome, metric) in cases.items():
        report = summarize([score_scenario(outcome), score_scenario(_perfect(BENIGN))])
        assert report["metrics"][metric] < 1.0, label
        assert report["misses"] and report["misses"][0]["id"] == ATTACK
    fp = Outcome(
        BY_ID[BENIGN],
        frozenset({"R05"}),
        (SeenIncident(frozenset({"R05"}), "high", "lock_user"),),
        0.1,
    )
    report = summarize([score_scenario(fp)])
    assert report["metrics"]["false_positive_rate"] == 1.0
    assert report["per_rule"]["R05"]["fp"] == 1 and report["per_rule"]["R05"]["precision"] == 0.0


def test_an_incident_must_contain_all_expected_rules() -> None:
    s = next(x for x in DATASET.scenarios if any(len(e.rules) > 1 for e in x.labels.incidents))
    exp = next(e for e in s.labels.incidents if len(e.rules) > 1)
    partial = SeenIncident(frozenset(exp.rules[:1]), exp.severity.value, exp.playbook)
    score = score_scenario(Outcome(s, frozenset(exp.rules), (partial,), 0.1))
    assert not next(e for e in score.expected if e.expected_rules == tuple(exp.rules)).found


def test_check_reports_every_violation() -> None:
    report = {"metrics": {"incident_recall": 0.5, "false_positive_rate": 0.3, "runtime_p95_s": 1}}
    failed = check(report, {"min": {"incident_recall": 0.9}, "max": {"false_positive_rate": 0.1}})
    assert failed == ["incident_recall 0.5 < 0.9", "false_positive_rate 0.3 > 0.1"]


def test_thresholds_file_names_real_metrics() -> None:
    assert set(THRESHOLDS["min"]) <= set(METRICS_MIN)
    assert set(THRESHOLDS["max"]) <= set(METRICS_MAX)


def test_render_is_readable() -> None:
    report = summarize([score_scenario(Outcome(BY_ID[ATTACK], frozenset(), (), 0.2))])
    report.update(triager="rules/1", dataset_version=DATASET.version)
    text = render(report)
    assert "incident recall" in text and f"{ATTACK}: missed" in text


# --- triager loading -------------------------------------------------------------------------
def test_load_triager() -> None:
    assert isinstance(load_triager("rules"), RuleBasedTriager)
    assert isinstance(load_triager("app.triage.rules:RuleBasedTriager"), RuleBasedTriager)
    for bad in ("os:system", "nope", "app.triage.rules:"):
        with pytest.raises((ValueError, TypeError, AttributeError)):
            load_triager(bad)


# --- runner on the real pipeline -------------------------------------------------------------
class AlwaysInvestigate:
    """A stand-in for any other Triager: rules' result, but always 'investigate'."""

    name, version = "investigate", "0"

    def triage(self, incident: Any, evidence: Any) -> TriageResult:
        r = RuleBasedTriager().triage(incident, evidence)
        return r.model_copy(
            update={"triager": "investigate/0", "suggested_playbook": "investigate"}
        )


SUBSET = ["atk-001", "atk-002", "atk-017", "ben-001"]


def _subset() -> list[Any]:
    return [s for s in DATASET.scenarios if any(s.id.startswith(p) for p in SUBSET)]


def test_runner_scores_any_triager(engine: Engine) -> None:
    rules = summarize([score_scenario(o) for o in run_all(engine, _subset(), RuleBasedTriager())])
    other = summarize([score_scenario(o) for o in run_all(engine, _subset(), AlwaysInvestigate())])
    assert rules["metrics"]["playbook_accuracy"] == 1.0
    assert other["metrics"]["playbook_accuracy"] < 1.0
    assert rules["metrics"]["incident_recall"] == other["metrics"]["incident_recall"] == 1.0


def test_changing_a_rule_threshold_changes_the_score(engine: Engine) -> None:
    brute = [s for s in DATASET.scenarios if "R01" in s.labels.expected_rules][:3]
    base = summarize([score_scenario(o) for o in run_all(engine, brute, RuleBasedTriager())])
    strict = summarize(
        [
            score_scenario(o)
            for o in run_all(
                engine, brute, RuleBasedTriager(), {"R01": {"attempts": 500, "spray_users": 100}}
            )
        ]
    )
    assert strict["metrics"]["incident_recall"] < base["metrics"]["incident_recall"]
    assert strict["per_rule"]["R01"]["fn"] > base["per_rule"]["R01"]["fn"]


def test_cli_check_mode_refuses_partial_runs(capsys: pytest.CaptureFixture[str]) -> None:
    mod = runpy.run_path(str(Path(REPO_ROOT / "eval" / "run_eval.py")))
    assert mod["main"](["--check", "--only", "atk-001"]) == 2
    assert mod["main"](["--rules", "[1]"]) == 2
