"""WP-14: the scenario dataset loads, validates, covers every rule, and its labels
agree with the real pipeline (except scenarios tagged known-fp / known-gap)."""

import copy
import importlib.util
import json
import re
from collections import Counter
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.tenancy import TENANT_OPTION
from app.evalset.loader import load_dataset
from app.evalset.replay import ReplayResult, replay
from app.evalset.schema import RULE_IDS, Scenario
from app.models import ParseStatus, RawEvent
from tests.pki import REPO_ROOT

SCENARIOS = REPO_ROOT / "eval" / "scenarios"
DATASET = load_dataset(SCENARIOS)
BY_ID = {s.id: s for s in DATASET.scenarios}


def _generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "eval_generate", REPO_ROOT / "eval" / "generate.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- dataset shape ---------------------------------------------------------------------------
def test_dataset_size_version_and_balance() -> None:
    kinds = Counter(s.labels.verdict for s in DATASET.scenarios)
    assert DATASET.version == "1.1.0"
    assert len(DATASET.scenarios) >= 60
    assert kinds["malicious"] >= 25 and kinds["benign"] >= 35


def test_every_rule_has_an_attack_and_a_benign_scenario() -> None:
    attacks = {r for s in DATASET.scenarios for r in s.labels.expected_rules}
    benign = {r for s in DATASET.scenarios for r in s.labels.exercises}
    assert set(RULE_IDS) <= attacks, sorted(set(RULE_IDS) - attacks)
    assert set(RULE_IDS) <= benign, sorted(set(RULE_IDS) - benign)


def test_files_are_exactly_what_the_generator_writes() -> None:
    files = _generator().build()
    on_disk = {p.name: p.read_text(encoding="utf-8") for p in SCENARIOS.glob("*.json")}
    assert on_disk == files, "run: cd backend && uv run python ../eval/generate.py"


def test_no_real_addresses() -> None:
    # Only documentation ranges (RFC 5737) and private names in synthetic data.
    allowed = ("192.0.2.", "198.51.100.", "203.0.113.")

    for s in DATASET.scenarios:
        for e in s.events:
            for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", e.line or ""):
                assert ip.startswith(allowed), (s.id, ip)


# --- schema rejects bad scenarios -------------------------------------------------------------
def _raw(sid: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((SCENARIOS / f"{sid}.json").read_text(encoding="utf-8"))
    return data


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["labels"].update(expected_rules=["R01"]),  # benign with alerts
        lambda d: d["labels"].update(exercises=[]),  # benign must exercise a rule
        lambda d: d.update(id="atk-099-wrong-kind"),  # atk id, benign labels
        lambda d: d["events"][0].update(server="nope"),  # undeclared server
        lambda d: d["events"].reverse(),  # unordered
        lambda d: d["events"][0].update(line="not syslog"),
        lambda d: d["events"][0].update(action="silence_check"),  # line and action
        lambda d: d.update(tenant_config={"retention": {"days": 1}}),
        lambda d: d["labels"].update(labeled_by="someone"),
        lambda d: d.update(extra_field=1),
    ],
)
def test_schema_rejects(mutate: Any) -> None:
    data = copy.deepcopy(_raw("ben-001-admin-mistypes-password"))
    mutate(data)
    with pytest.raises(ValidationError):
        Scenario.model_validate(data)


def test_schema_rejects_inconsistent_attack_labels() -> None:
    data = copy.deepcopy(_raw("atk-004-spray-then-login"))
    data["labels"]["expected_rules"] = ["R01"]  # incident also has R02
    with pytest.raises(ValidationError):
        Scenario.model_validate(data)
    data = copy.deepcopy(_raw("atk-004-spray-then-login"))
    data["labels"]["severity"] = "low"  # not the incident's severity
    with pytest.raises(ValidationError):
        Scenario.model_validate(data)


# --- labels agree with the pipeline -----------------------------------------------------------
def _check(result: ReplayResult, s: Scenario) -> list[str]:
    problems = []
    fired = result.rules
    expected = set(s.labels.expected_rules)
    if s.labels.verdict == "benign" and "known-fp" not in s.tags and fired:
        problems.append(f"benign scenario raised {sorted(fired)}")
    if s.labels.verdict == "malicious" and "known-gap" not in s.tags:
        if fired != expected:
            problems.append(f"rules {sorted(fired)} != expected {sorted(expected)}")
        for inc in s.labels.incidents:
            match = [i for i in result.incidents if set(inc.rules) <= i.rules]
            if len(match) != 1:
                problems.append(f"incident {inc.rules}: {len(match)} matching incidents")
            elif match[0].severity != inc.severity:
                problems.append(
                    f"incident {inc.rules}: severity {match[0].severity.value} "
                    f"!= {inc.severity.value}"
                )
    if "known-fp" in s.tags and not fired:
        problems.append("tagged known-fp but nothing fired: remove the tag")
    if "known-gap" in s.tags and expected <= fired:
        problems.append("tagged known-gap but detected: remove the tag")
    return problems


@pytest.mark.parametrize("sid", sorted(BY_ID))
def test_scenario_replays_as_labeled(db_session: Session, sid: str) -> None:
    s = BY_ID[sid]
    result = replay(db_session, s)
    statuses = dict(
        db_session.execute(
            select(RawEvent.parse_status, func.count()).group_by(RawEvent.parse_status),
            execution_options={TENANT_OPTION: result.tenant_id},
        ).all()
    )
    # Every generated line uses a recorded format the parsers know.
    assert set(statuses) <= {ParseStatus.PARSED}, statuses
    problems = _check(result, s)
    detail = [(a.rule_id, a.severity.value, a.title) for a in result.alerts]
    assert not problems, f"{sid}: {problems}; alerts={detail}"


def test_replay_is_isolated_per_scenario(db_session: Session) -> None:
    a = replay(db_session, BY_ID["atk-001-ssh-password-spray"])
    b = replay(db_session, BY_ID["atk-001-ssh-password-spray"])
    assert a.tenant_id != b.tenant_id and a.rules == b.rules == {"R01"}


def test_readme_documents_the_label_format() -> None:
    text = (REPO_ROOT / "eval" / "README.md").read_text(encoding="utf-8")
    for word in ("known-fp", "known-gap", "labeled_by", "generate.py", "dataset_version"):
        assert word in text, word


def test_paths() -> None:
    assert isinstance(SCENARIOS, Path) and SCENARIOS.is_dir()
