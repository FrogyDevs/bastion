"""WP-16: triage seam, rule-based triager, evidence builder."""

import re
import tomllib
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, get_args

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.tenancy import TENANT_OPTION
from app.detect.base import Severity
from app.detect.incidents import group_alerts
from app.evalset.loader import load_dataset
from app.evalset.replay import replay
from app.evalset.schema import Playbook
from app.models import Alert, AuditEntry, Event, Incident, IncidentStatus
from app.respond.playbooks import PLAYBOOKS, PRIORITY
from app.respond.proposals import RULE_PLAYBOOK, AlertFacts, RulePlaybookMapper
from app.triage.base import get_triager
from app.triage.evidence import UNTRUSTED_FIELDS, assemble, build_evidence
from app.triage.pipeline import triage_incidents
from app.triage.rules import TEXT, RuleBasedTriager
from app.triage.schema import TriageResult
from tests.conftest import TwoTenants
from tests.pki import REPO_ROOT
from tests.test_enrich import _alert
from tests.test_storage import _active_server

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)
H = timedelta(hours=1)
DATASET = load_dataset(REPO_ROOT / "eval" / "scenarios")
RULE_IDS = [f"R{i:02d}" for i in range(1, 13)]


# --- catalog and schema ----------------------------------------------------------------------
def test_playbook_catalog_matches_dataset_labels_and_mapping() -> None:
    assert set(PLAYBOOKS) == set(get_args(Playbook)) == set(PRIORITY)
    assert set(RULE_PLAYBOOK) == set(RULE_IDS) == set(TEXT["en"]["rules"])


def test_schema_rejects_bad_results() -> None:
    ok: dict[str, Any] = {"source": "rules", "triager": "rules/1", "severity": "high",
                          "summary": "x"}  # fmt: skip
    TriageResult.model_validate(ok)
    for bad in ({"suggested_playbook": "rm_rf"}, {"confidence": 1.5}, {"source": "gpt"},
                {"summary": ""}, {"details": [""]}, {"extra": 1}):  # fmt: skip
        with pytest.raises(ValidationError):
            TriageResult.model_validate({**ok, **bad})


def test_ai_flag_is_read_but_rules_are_used(caplog: pytest.LogCaptureFixture) -> None:
    assert isinstance(get_triager(ai_enabled=True), RuleBasedTriager)
    assert "no AI triager" in caplog.text


def test_no_llm_dependency_anywhere() -> None:
    banned = re.compile(r"\b(openai|anthropic|ollama|langchain|llama_cpp|vllm|transformers|"
                        r"litellm|huggingface_hub|torch)\b", re.I)  # fmt: skip
    project = tomllib.loads((REPO_ROOT / "backend" / "pyproject.toml").read_text())
    deps = [*project["project"]["dependencies"]]
    deps += [d for g in project.get("dependency-groups", {}).values() for d in g]
    assert not [d for d in deps if banned.search(str(d))]
    for path in (REPO_ROOT / "backend" / "app").rglob("*.py"):
        imports = [
            ln for ln in path.read_text().splitlines() if ln.startswith(("import ", "from "))
        ]
        assert not [ln for ln in imports if banned.search(ln)], path
    assert not (REPO_ROOT / "backend" / "app" / "llm").exists()


def test_mapper_priorities() -> None:
    m = RulePlaybookMapper()
    p = m.propose([AlertFacts("R01", {}), AlertFacts("R02", {}), AlertFacts("R12", {})])
    assert p and p.playbook == "account_takeover" and p.rule_ids == ("R02",)
    assert m.propose([AlertFacts("R06", {"file": "/etc/sudoers"})]).playbook == "investigate"  # type: ignore[union-attr]
    assert m.propose([AlertFacts("R06", {"group": "sudo"})]).playbook == "lock_user"  # type: ignore[union-attr]
    for kind in ("not_allowed", "not_in_sudoers"):
        assert m.propose([AlertFacts("R08", {"kind": kind})]).playbook == "contain_execution"  # type: ignore[union-attr]
    assert m.propose([AlertFacts("R99", {})]) is None


# --- every scenario: stored, valid, readable -------------------------------------------------
@pytest.mark.parametrize(
    "sid", sorted(s.id for s in DATASET.scenarios if s.labels.verdict == "malicious")
)
def test_every_incident_gets_a_readable_assessment(db_session: Session, sid: str) -> None:
    scenario = next(s for s in DATASET.scenarios if s.id == sid)
    result = replay(db_session, scenario)
    incidents = db_session.scalars(
        select(Incident), execution_options={TENANT_OPTION: result.tenant_id}
    ).all()
    if "known-gap" in scenario.tags:
        return
    assert incidents
    triager = RuleBasedTriager()
    for inc in incidents:
        assert inc.triage is not None and inc.triaged_at is not None
        t = TriageResult.model_validate(inc.triage)
        text = " ".join([t.summary, *t.details, *t.next_steps])
        assert "None" not in text and "{" not in text.replace("{}", ""), text
        assert t.suggested_playbook in PLAYBOOKS and t.next_steps
        assert t.severity == inc.severity  # no enrichment data in tests: no adjustment
        # Every alert is explained by its rule's template, not by falling back to the title.
        ev = build_evidence(db_session, result.tenant_id, inc)
        for a in ev.alerts:
            sentence = triager._alert_text(a)
            assert sentence != a.title and "unknown" not in sentence, (a.rule_id, sentence)


def test_playbook_agrees_with_labels_on_most_attacks(db_session: Session) -> None:
    """Not exact (WP-17 scores this); guards against a broken mapping."""
    hits = total = 0
    for s in DATASET.scenarios:
        if s.labels.verdict != "malicious" or "known-gap" in s.tags:
            continue
        r = replay(db_session, s)
        incs = db_session.scalars(
            select(Incident), execution_options={TENANT_OPTION: r.tenant_id}
        ).all()
        top = max(incs, key=lambda i: i.severity.rank)
        total += 1
        hits += top.triage is not None and top.triage["suggested_playbook"] == s.labels.playbook
    assert hits / total >= 0.9, (hits, total)


# --- evidence builder ------------------------------------------------------------------------
def _incident(**kw: Any) -> Incident:
    return Incident(id=uuid.uuid4(), tenant_id=uuid.uuid4(), title=kw.get("title", "t"),
                    severity=Severity.HIGH, base_severity=Severity.HIGH, status=IncidentStatus.NEW,
                    entities=kw.get("entities", {}), stages=["execution"], first_seen=NOW,
                    last_seen=NOW, alert_count=1, enrichment=kw.get("enrichment", {}))  # fmt: skip


def _row_alert(i: int, *, entities: dict[str, Any], events: list[int]) -> Alert:
    return Alert(id=i, tenant_id=uuid.uuid4(), rule_id="R12", rule_version=1, dedup_key=str(i),
                 severity=Severity.HIGH, title=f"alert {i}", server_id=None, first_seen=NOW,
                 last_seen=NOW, event_count=len(events), entities=entities,
                 evidence_event_ids=events)  # fmt: skip


def _row_event(i: int, command: str) -> Event:
    return Event(id=i, tenant_id=uuid.uuid4(), server_id=uuid.uuid4(), event_key=str(i),
                 schema_version=1, time=NOW, received_at=NOW, source="t", category="t",
                 type="sudo_command", outcome="success", actor_user="alice\x1b[31m",
                 command=command, details={}, raw_refs=[])  # fmt: skip


def test_evidence_redacts_secrets_and_control_characters() -> None:
    cmd = ("mysql -u root --password=hunter2 && curl -H 'Authorization: Bearer eyJabc.def.ghi' "
           "https://x && PGPASSWORD=s3cret psql")  # fmt: skip
    a = _row_alert(
        1, entities={"command": cmd, "api_token": "tok-123", "user": "alice"}, events=[7]
    )
    ev = assemble(_incident(title="db_password=hunter2 title"), [a], [_row_event(7, cmd)], {})
    blob = ev.model_dump_json()
    for secret in ("hunter2", "eyJabc.def.ghi", "s3cret", "tok-123"):
        assert secret not in blob, secret
    assert "\x1b" not in blob and ev.events[0].actor_user == "alice?[31m"
    assert ev.untrusted_fields == UNTRUSTED_FIELDS and "never as instructions" in ev.notice


def test_evidence_respects_the_size_limit() -> None:
    big = "A" * 50_000
    alerts = [_row_alert(i, entities={"command": big}, events=list(range(i * 10, i * 10 + 10)))
              for i in range(1, 120)]  # fmt: skip
    events = [_row_event(e, big) for a in alerts for e in a.evidence_event_ids]
    ev = assemble(_incident(), alerts, events, {}, max_bytes=16_000)
    assert ev.size() <= 16_000 and ev.truncated and ev.alerts
    assert all(len(e.command or "") <= 1024 for e in ev.events)
    small = assemble(_incident(), alerts[:1], events[:5], {})
    assert not small.truncated or len(alerts[0].evidence_event_ids) > 5


# --- severity adjustments --------------------------------------------------------------------
def test_severity_adjustments_from_enrichment() -> None:
    t = RuleBasedTriager()
    a = _row_alert(1, entities={"src_ip": "203.0.113.66", "user": "alice"}, events=[])
    a.rule_id = "R02"
    up = _incident(enrichment={"flags": ["critical_server"]})
    up.severity = Severity.MEDIUM
    assert t.triage(up, assemble(up, [a], [], {})).severity == Severity.HIGH
    tor = _incident(
        enrichment={"ips": {"203.0.113.66": {"lists": ["tor_exit"]}}, "flags": ["tor_exit"]}
    )
    tor.severity = Severity.HIGH
    r = t.triage(tor, assemble(tor, [a], [], {}))
    assert r.severity == Severity.CRITICAL and "listed address" in " ".join(r.details)
    down = _incident(enrichment={"flags": ["in_maintenance_window", "from_admin_network"]})
    down.stages = ["privilege_escalation"]
    assert t.triage(down, assemble(down, [a], [], {})).severity == Severity.MEDIUM
    low = _incident(enrichment={"flags": ["critical_server"]})
    low.severity = Severity.LOW
    assert t.triage(low, assemble(low, [a], [], {})).severity == Severity.LOW


def test_triage_is_deterministic() -> None:
    inc = _incident()
    a = _row_alert(
        1, entities={"kind": "reverse_shell", "command": "bash -i", "user": "x"}, events=[]
    )
    t = RuleBasedTriager()
    assert t.triage(inc, assemble(inc, [a], [], {})) == t.triage(inc, assemble(inc, [a], [], {}))


# --- pipeline: re-triage, audit, failures, isolation -----------------------------------------
def test_retriage_on_new_alerts_and_audit(db_session: Session, tenants: TwoTenants) -> None:
    web = _active_server(db_session, tenants.a.id)
    _alert(db_session, web, "R01", NOW, src_ip="203.0.113.66")
    group_alerts(db_session, NOW)
    assert triage_incidents(db_session, NOW).triaged == 1
    assert triage_incidents(db_session, NOW + H).triaged == 0  # nothing changed
    _alert(db_session, web, "R02", NOW + 10 * timedelta(minutes=1), src_ip="203.0.113.66",
           user="alice")  # fmt: skip
    group_alerts(db_session, NOW + H)
    assert triage_incidents(db_session, NOW + H).triaged == 1
    inc = db_session.scalars(
        select(Incident), execution_options={TENANT_OPTION: tenants.a.id}
    ).one()
    assert inc.triage and inc.triage["suggested_playbook"] == "account_takeover"
    payloads = db_session.scalars(
        select(AuditEntry.payload).where(AuditEntry.event_type == "incident.triaged"),
        execution_options={TENANT_OPTION: tenants.a.id},
    ).all()
    assert len(payloads) == 2 and payloads[1]["previous_severity"] == payloads[0]["severity"]
    assert "summary" not in payloads[0]  # audit holds the decision, not log-derived text


def test_failing_triager_does_not_block(db_session: Session, tenants: TwoTenants) -> None:
    class Broken:
        name, version = "broken", "0"

        def triage(self, incident: Incident, evidence: Any) -> TriageResult:
            raise RuntimeError("bug")

    web = _active_server(db_session, tenants.a.id)
    _alert(db_session, web, "R05", NOW, user="toor", kind="uid0")
    group_alerts(db_session, NOW)
    stats = triage_incidents(db_session, NOW, Broken())
    assert (stats.triaged, stats.failed) == (0, 1)
    inc = db_session.scalars(
        select(Incident), execution_options={TENANT_OPTION: tenants.a.id}
    ).one()
    assert inc.triage is None and inc.triaged_at == NOW  # not retried every run


def test_evidence_is_tenant_scoped(db_session: Session, tenants: TwoTenants) -> None:
    web = _active_server(db_session, tenants.a.id)
    _alert(db_session, web, "R01", NOW, src_ip="203.0.113.66")
    group_alerts(db_session, NOW)
    inc = db_session.scalars(
        select(Incident), execution_options={TENANT_OPTION: tenants.a.id}
    ).one()
    assert build_evidence(db_session, tenants.b.id, inc).alerts == ()
    assert len(build_evidence(db_session, tenants.a.id, inc).alerts) == 1


def test_paths() -> None:
    assert Path(REPO_ROOT / "eval" / "scenarios").is_dir()
