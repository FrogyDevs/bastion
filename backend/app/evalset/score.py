"""Score detection and triage against the labeled dataset (WP-17).

Definitions (all over the whole dataset, known-fp/known-gap included: labels
are ground truth, so known weaknesses cost points):

- incident_recall: expected incidents that were found / expected incidents.
  An expected incident is found when one incident contains all its rules.
- scenario_detection_rate: attack scenarios whose expected incidents were all found.
- false_positive_rate: benign scenarios that produced any incident / benign scenarios.
- severity_accuracy: found incidents whose triage severity equals the label.
- severity_within_one: same, allowing one level of difference.
- playbook_accuracy: found incidents whose suggested playbook equals the label.
- per_rule: for each rule, scenarios where it was expected and fired (tp), expected
  and silent (fn), fired without being expected (fp), with precision and recall.
- runtime: wall time of the replay (store, normalize, detect, enrich, group, triage).
"""

from __future__ import annotations

import statistics
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from app.detect.base import Severity
from app.evalset.schema import RULE_IDS, Scenario

LEVELS = list(Severity)
METRICS_MIN = ("incident_recall", "scenario_detection_rate", "severity_accuracy",
               "severity_within_one", "playbook_accuracy")  # fmt: skip
METRICS_MAX = ("false_positive_rate", "runtime_p95_s")


@dataclass(frozen=True)
class SeenIncident:
    rules: frozenset[str]
    severity: str | None  # triage severity; None if not triaged
    playbook: str | None


@dataclass
class Outcome:
    """What the pipeline produced for one scenario."""

    scenario: Scenario
    fired_rules: frozenset[str]
    incidents: tuple[SeenIncident, ...]
    seconds: float


@dataclass
class IncidentScore:
    expected_rules: tuple[str, ...]
    found: bool
    expected_severity: str
    severity: str | None = None
    expected_playbook: str = ""
    playbook: str | None = None


@dataclass
class ScenarioScore:
    id: str
    verdict: str
    tags: tuple[str, ...]
    fired_rules: tuple[str, ...]
    incidents_found: int
    expected: list[IncidentScore] = field(default_factory=list)
    seconds: float = 0.0

    @property
    def ok(self) -> bool:
        if self.verdict == "benign":
            return self.incidents_found == 0
        return all(
            e.found and e.severity == e.expected_severity and e.playbook == e.expected_playbook
            for e in self.expected
        )


def _match(expected: Sequence[str], seen: Sequence[SeenIncident]) -> SeenIncident | None:
    want = set(expected)
    candidates = [i for i in seen if want <= i.rules]
    # The smallest incident that explains the expectation (closest match).
    return min(candidates, key=lambda i: len(i.rules)) if candidates else None


def score_scenario(o: Outcome) -> ScenarioScore:
    s = o.scenario
    result = ScenarioScore(
        id=s.id,
        verdict=s.labels.verdict,
        tags=tuple(s.tags),
        fired_rules=tuple(sorted(o.fired_rules)),
        incidents_found=len(o.incidents),
        seconds=o.seconds,
    )
    for exp in s.labels.incidents:
        hit = _match(exp.rules, o.incidents)
        result.expected.append(
            IncidentScore(
                expected_rules=tuple(exp.rules),
                found=hit is not None,
                expected_severity=exp.severity.value,
                severity=hit.severity if hit else None,
                expected_playbook=exp.playbook,
                playbook=hit.playbook if hit else None,
            )
        )
    return result


def _ratio(n: int, d: int) -> float:
    return round(n / d, 4) if d else 1.0


def summarize(scores: Sequence[ScenarioScore]) -> dict[str, Any]:
    attacks = [s for s in scores if s.verdict == "malicious"]
    benign = [s for s in scores if s.verdict == "benign"]
    expected = [e for s in attacks for e in s.expected]
    found = [e for e in expected if e.found]
    close = [
        e
        for e in found
        if e.severity is not None
        and abs(LEVELS.index(Severity(e.severity)) - LEVELS.index(Severity(e.expected_severity)))
        <= 1
    ]
    per_rule: dict[str, dict[str, Any]] = {}
    for rule in RULE_IDS:
        tp = fn = fp = 0
        for s in scores:
            expected_here = any(rule in e.expected_rules for e in s.expected)
            fired = rule in s.fired_rules
            tp += expected_here and fired
            fn += expected_here and not fired
            fp += fired and not expected_here
        per_rule[rule] = {
            "tp": tp, "fn": fn, "fp": fp,
            "precision": _ratio(tp, tp + fp), "recall": _ratio(tp, tp + fn),
        }  # fmt: skip
    times = sorted(s.seconds for s in scores)
    p95 = times[min(len(times) - 1, round(0.95 * (len(times) - 1)))] if times else 0.0
    return {
        "scenarios": len(scores),
        "attack_scenarios": len(attacks),
        "benign_scenarios": len(benign),
        "metrics": {
            "incident_recall": _ratio(len(found), len(expected)),
            "scenario_detection_rate": _ratio(
                sum(all(e.found for e in s.expected) for s in attacks), len(attacks)
            ),
            "false_positive_rate": _ratio(sum(s.incidents_found > 0 for s in benign), len(benign)),
            "severity_accuracy": _ratio(
                sum(e.severity == e.expected_severity for e in found), len(found)
            ),
            "severity_within_one": _ratio(len(close), len(found)),
            "playbook_accuracy": _ratio(
                sum(e.playbook == e.expected_playbook for e in found), len(found)
            ),
            "runtime_total_s": round(sum(times), 3),
            "runtime_mean_s": round(statistics.fmean(times), 4) if times else 0.0,
            "runtime_p95_s": round(p95, 4),
        },
        "per_rule": per_rule,
        "misses": [
            {
                "id": s.id,
                "tags": list(s.tags),
                "fired": list(s.fired_rules),
                "incidents": s.incidents_found,
                "expected": [
                    {
                        "rules": list(e.expected_rules),
                        "found": e.found,
                        "severity": [e.expected_severity, e.severity],
                        "playbook": [e.expected_playbook, e.playbook],
                    }
                    for e in s.expected
                ],
            }
            for s in scores
            if not s.ok
        ],
    }


def check(report: dict[str, Any], thresholds: dict[str, Any]) -> list[str]:
    """Violations of `{"min": {...}, "max": {...}}` thresholds, as readable lines."""
    m = report["metrics"]
    out = []
    for name, floor in (thresholds.get("min") or {}).items():
        if m.get(name, 0.0) < floor:
            out.append(f"{name} {m.get(name)} < {floor}")
    for name, ceiling in (thresholds.get("max") or {}).items():
        if m.get(name, 0.0) > ceiling:
            out.append(f"{name} {m.get(name)} > {ceiling}")
    return out


def render(report: dict[str, Any]) -> str:
    """Readable summary for terminals and CI logs."""
    m = report["metrics"]

    def pct(v: float) -> str:
        return f"{v * 100:5.1f} %"

    lines = [
        f"Bastion eval: triager {report.get('triager')}, dataset {report.get('dataset_version')}"
        f" ({report['attack_scenarios']} attack, {report['benign_scenarios']} benign scenarios)",
        "",
        f"  incident recall          {pct(m['incident_recall'])}",
        f"  scenario detection rate  {pct(m['scenario_detection_rate'])}",
        f"  false positive rate      {pct(m['false_positive_rate'])}",
        f"  severity accuracy        {pct(m['severity_accuracy'])}"
        f"   (within one level {pct(m['severity_within_one'])})",
        f"  playbook accuracy        {pct(m['playbook_accuracy'])}",
        f"  runtime                  {m['runtime_total_s']:.1f} s total, "
        f"{m['runtime_mean_s'] * 1000:.0f} ms mean, {m['runtime_p95_s'] * 1000:.0f} ms p95",
        "",
        "  rule   tp  fn  fp  precision  recall",
    ]
    for rule, r in report["per_rule"].items():
        lines.append(
            f"  {rule}  {r['tp']:3d} {r['fn']:3d} {r['fp']:3d}   {pct(r['precision'])}  "
            f"{pct(r['recall'])}"
        )
    if report["misses"]:
        lines += ["", f"  {len(report['misses'])} scenario(s) not fully right:"]
        for miss in report["misses"]:
            tags = f" [{', '.join(t for t in miss['tags'] if t.startswith('known'))}]"
            why = []
            if not miss["expected"]:
                why.append(f"{miss['incidents']} incident(s) on a benign scenario")
            for e in miss["expected"]:
                if not e["found"]:
                    why.append(f"missed {'+'.join(e['rules'])}")
                else:
                    if e["severity"][0] != e["severity"][1]:
                        why.append(f"severity {e['severity'][1]} (want {e['severity'][0]})")
                    if e["playbook"][0] != e["playbook"][1]:
                        why.append(f"playbook {e['playbook'][1]} (want {e['playbook'][0]})")
            lines.append(f"    {miss['id']}{tags if tags != ' []' else ''}: {'; '.join(why)}")
    return "\n".join(lines)
