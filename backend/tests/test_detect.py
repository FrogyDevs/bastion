"""Detection engine core: rule metadata, runner idempotency, isolation, overrides."""

import re
import uuid
from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import ClassVar

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import cli
from app.core.config import Settings
from app.core.repositories import SettingRepository
from app.core.tenancy import TENANT_OPTION
from app.detect.base import (
    MITRE_ID,
    AlertDraft,
    EventView,
    Rule,
    RuleConfig,
    RuleContext,
    Severity,
    bucket,
)
from app.detect.engine import run_detection
from app.detect.incidents import group_alerts, recent_incidents
from app.detect.rules import ALL_RULES
from app.detect.rules.r00_logging_stopped import LoggingStopped
from app.detect.testing import event, run_rule
from app.ingest.normalize import normalize_pending
from app.models import Alert, AuditEntry, Server
from tests.conftest import TwoTenants
from tests.test_normalize import LATER, _ingest, _line
from tests.test_storage import NOW, _active_server

RUN_AT = LATER + timedelta(seconds=10)
STOP = "exiting on signal 15."


# --- rule metadata ---------------------------------------------------------------------------
def test_rule_metadata_is_complete() -> None:
    ids = [r.id for r in ALL_RULES]
    assert len(ids) == len(set(ids))
    for rule in ALL_RULES:
        assert rule.id and rule.name and rule.description and rule.event_types
        assert rule.mitre and all(MITRE_ID.match(t) for t in rule.mitre), rule.id
        assert isinstance(rule.default_severity, Severity)
        assert rule.config_model().enabled is True  # defaults alone are valid
        assert len(rule.id) <= 16


def test_r00_with_the_test_helper() -> None:
    alerts = run_rule(
        LoggingStopped(),
        [event("logging_stopped"), event("ssh_login", outcome="failure"), event("logging_stopped")],
    )
    assert len(alerts) == 2 and alerts[0].title == "rsyslog stopped"
    assert run_rule(LoggingStopped(), [event("logging_started")]) == []


# --- engine (database) -----------------------------------------------------------------------
class FailedLoginBurst(Rule):
    """Test-only windowed rule: >= `threshold` failed logins from one IP per 10 minutes."""

    class Config(RuleConfig):
        threshold: int = 3

    id = "T01"
    name = "test burst"
    description = "test"
    mitre = ("T1110",)
    default_severity = Severity.LOW
    config_model = Config
    event_types = frozenset({"ssh_login"})
    window: ClassVar[timedelta] = timedelta(minutes=10)

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        cfg = self.config(ctx)
        groups: dict[tuple[str, int], list[EventView]] = defaultdict(list)
        for e in events:
            if e.outcome == "failure" and e.src_ip:
                groups[(e.src_ip, bucket(e.time, self.window))].append(e)
        return [
            AlertDraft(
                dedup_key=f"{ip}:{b}",
                title=f"{len(es)} failures from {ip}",
                first_seen=es[0].time,
                last_seen=es[-1].time,
                entities={"src_ip": ip},
                evidence=[e.id for e in es],
                severity=Severity.HIGH if len(es) >= 10 else None,
            )
            for (ip, b), es in groups.items()
            if len(es) >= cfg.threshold
        ]


class Broken(Rule):
    id = "T02"
    name = "broken"
    description = "always raises"
    mitre = ("T1110",)
    default_severity = Severity.LOW
    event_types = frozenset({"logging_stopped"})

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        raise RuntimeError("rule bug")


class BadDraft(Broken):
    """Fails while storing (unknown server id violates the foreign key)."""

    id = "T03"

    def evaluate(self, events: Sequence[EventView], ctx: RuleContext) -> list[AlertDraft]:
        e = events[0]
        return [AlertDraft("x", "x", e.time, e.time, {}, [e.id], server_id=uuid.uuid4())]


def _alerts(session: Session, tenant_id: uuid.UUID) -> list[Alert]:
    return list(
        session.scalars(
            select(Alert).order_by(Alert.id), execution_options={TENANT_OPTION: tenant_id}
        )
    )


def _alert_audits(session: Session, tenant_id: uuid.UUID) -> list[AuditEntry]:
    return list(
        session.scalars(
            select(AuditEntry).where(AuditEntry.event_type == "detection.alert_created"),
            execution_options={TENANT_OPTION: tenant_id},
        )
    )


def _stop_logging(session: Session, server: Server, n: int = 1) -> None:
    lines = [
        _line("rsyslogd", f'[origin software="rsyslogd"] {STOP}', ts=f"2026-11-29T11:59:0{i}Z")
        for i in range(n)
    ]
    _ingest(session, server, lines)
    normalize_pending(session, LATER)


def _failures(session: Session, server: Server, ports: range) -> None:
    lines = [
        _line(
            "sshd",
            f"Failed password for root from 203.0.113.9 port {p} ssh2",
            ts=f"2026-11-29T11:59:{p % 60:02d}Z",
        )
        for p in ports
    ]
    _ingest(session, server, lines)
    normalize_pending(session, LATER)


def test_end_to_end_and_idempotent(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)
    _stop_logging(db_session, server)
    first = run_detection(db_session, RUN_AT)
    again = run_detection(db_session, RUN_AT + timedelta(seconds=30))
    assert (first.created, again.created, again.updated) == (1, 0, 0)

    [alert] = _alerts(db_session, tenants.a.id)
    assert (alert.rule_id, alert.severity, alert.server_id) == ("R10", Severity.MEDIUM, server.id)
    assert alert.event_count == 1 and len(alert.evidence_event_ids) == 1
    [audit] = _alert_audits(db_session, tenants.a.id)
    assert audit.target == f"alert:{alert.id}" and audit.payload["rule_id"] == "R10"


def test_windowed_alert_grows_instead_of_duplicating(
    db_session: Session, tenants: TwoTenants
) -> None:
    rules = (FailedLoginBurst(),)
    server = _active_server(db_session, tenants.a.id)
    _failures(db_session, server, range(1, 4))
    assert run_detection(db_session, RUN_AT, rules).created == 1
    _failures(db_session, server, range(4, 12))
    stats = run_detection(db_session, RUN_AT, rules)
    assert (stats.created, stats.updated) == (0, 1)

    [alert] = _alerts(db_session, tenants.a.id)
    assert alert.event_count == 11 and len(alert.evidence_event_ids) == 11
    assert alert.severity == Severity.HIGH  # escalated by the rule
    assert alert.title == "11 failures from 203.0.113.9"
    assert len(_alert_audits(db_session, tenants.a.id)) == 1


def test_rule_failures_are_isolated(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)
    _stop_logging(db_session, server)
    stats = run_detection(db_session, RUN_AT, (Broken(), BadDraft(), LoggingStopped()))
    assert stats.errors == 2 and set(stats.failed_rules) == {"T02", "T03"}
    assert [a.rule_id for a in _alerts(db_session, tenants.a.id)] == ["R00"]


def test_per_tenant_overrides(db_session: Session, tenants: TwoTenants) -> None:
    rules = (FailedLoginBurst(), LoggingStopped())
    a = _active_server(db_session, tenants.a.id)
    b = _active_server(db_session, tenants.b.id)
    for server in (a, b):
        _stop_logging(db_session, server)
        _failures(db_session, server, range(1, 3))  # 2 failures: below the default of 3
    SettingRepository(db_session, tenants.a.id).set_value(
        "rules", {"R00": {"enabled": False}, "T01": {"threshold": 2}}
    )
    SettingRepository(db_session, tenants.b.id).set_value(
        "rules",
        {"R00": {"severity": "critical"}, "T01": {"threshold": "lots"}},  # T01 invalid
    )
    run_detection(db_session, RUN_AT, rules)
    assert [(x.rule_id, x.severity) for x in _alerts(db_session, tenants.a.id)] == [
        ("T01", Severity.LOW)
    ]
    assert [(x.rule_id, x.severity) for x in _alerts(db_session, tenants.b.id)] == [
        ("R00", Severity.CRITICAL)
    ]


def test_alerts_are_tenant_isolated(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)
    _stop_logging(db_session, server, n=2)
    run_detection(db_session, RUN_AT)
    assert len(_alerts(db_session, tenants.a.id)) == 2
    assert _alerts(db_session, tenants.b.id) == []
    assert _alert_audits(db_session, tenants.b.id) == []


# --- CLI -------------------------------------------------------------------------------------
def test_cli_rules_and_alerts(db_session: Session, tenants: TwoTenants, settings: Settings) -> None:
    slug = tenants.a.slug
    out = cli.run(["rules", "list", "--tenant", slug], settings, db_session)
    assert "R10\tLogging stopped, logs tampered with, or server silent\tTrue\tmedium" in out
    cli.run(
        ["rules", "set", "--tenant", slug, "--rule", "R10", "--config", '{"severity": "high"}'],
        settings,
        db_session,
    )
    assert "R10\tLogging stopped, logs tampered with, or server silent\tTrue\thigh" in cli.run(
        ["rules", "list", "--tenant", slug], settings, db_session
    )
    for bad in ('{"severity": "extreme"}', '{"nope": 1}', "[1]", "not json"):
        with pytest.raises(cli.CliError):
            cli.run(
                ["rules", "set", "--tenant", slug, "--rule", "R10", "--config", bad],
                settings,
                db_session,
            )
    with pytest.raises(cli.CliError):
        cli.run(
            ["rules", "set", "--tenant", slug, "--rule", "R99", "--config", "{}"],
            settings,
            db_session,
        )

    server = _active_server(db_session, tenants.a.id)
    _stop_logging(db_session, server)
    run_detection(db_session, RUN_AT)
    listing = cli.run(["alerts", "list", "--tenant", slug], settings, db_session)
    assert "R10\thigh\topen\t1\trsyslog stopped" in listing


def test_engine_outcome_filter_and_newest_events_over_the_limit(
    db_session: Session, tenants: TwoTenants
) -> None:
    from app.detect.engine import load_events

    class SuccessOnly(FailedLoginBurst):
        id = "T04"
        outcomes = frozenset({"success"})

    server = _active_server(db_session, tenants.a.id)
    _failures(db_session, server, range(1, 6))  # received at NOW, times 11:59:01..05
    ok = _line(
        "sshd", "Accepted publickey for alice from 203.0.113.5 port 9 ssh2: ED25519 SHA256:x"
    )
    _ingest(db_session, server, [ok], at=NOW + timedelta(seconds=5))
    normalize_pending(db_session, LATER)

    only_ok = load_events(db_session, tenants.a.id, SuccessOnly(), RUN_AT)
    assert [e.outcome for e in only_ok] == ["success"]
    newest = load_events(db_session, tenants.a.id, FailedLoginBurst(), RUN_AT, limit=3)
    # The newest *received* rows are kept (the success arrived last), then sorted by event time.
    assert len(newest) == 3 and "success" in [e.outcome for e in newest]
    assert [e.time for e in newest] == sorted(e.time for e in newest)


def test_all_rules_on_recorded_fixtures(db_session: Session, tenants: TwoTenants) -> None:
    from app.ingest.replay import fixture_lines
    from app.ingest.storage import store_batch
    from tests.test_storage import FIXTURE_FILES, _msg

    server = _active_server(db_session, tenants.a.id)
    lines = list(fixture_lines(FIXTURE_FILES))
    # Received after the recorded timestamps (15:08-15:12), as on a real deployment.
    received = datetime(2026, 11, 29, 16, 0, tzinfo=UTC)
    store_batch(db_session, [_msg(server, x, received) for x in lines])
    normalize_pending(db_session, received + timedelta(minutes=1), limit=100_000)
    stats = run_detection(db_session, received + timedelta(minutes=2))
    assert stats.errors == 0
    fired = {a.rule_id: a.title for a in _alerts(db_session, tenants.a.id)}
    # The recordings: a 5-account spray from 203.0.113.11, then alice logs in from it.
    assert fired["R01"].startswith("SSH password spray from 203.0.113.11")
    # All four recordings land on one test server, so later logins see more failures.
    assert re.fullmatch(
        r"SSH login as alice from 203.0.113.11 after \d+ failed attempts", fired["R02"]
    )
    titles = {(a.rule_id, a.title) for a in _alerts(db_session, tenants.a.id)}
    assert ("R05", "New local user mallory (uid 1003)") in titles
    assert ("R06", "alice added to admin group sudo") in titles
    assert ("R07", "SSH authorized_keys changed: /root/.ssh/authorized_keys") in titles
    assert ("R09", "crontab of alice changed") in titles
    assert any(r == "R12" and t.startswith("Reverse shell: bash -c bash -i") for r, t in titles)
    assert {r for r, _ in titles} >= {"R01", "R02", "R05", "R06", "R07", "R08", "R09", "R12"}
    group_alerts(db_session, RUN_AT)
    [incident] = recent_incidents(db_session, tenants.a.id)  # one host, one attack story
    assert incident.severity == Severity.CRITICAL
    assert set(incident.entities["rules"]) >= {"R01", "R02", "R06", "R09", "R12"}
    assert incident.title.startswith("Possible compromise of alice:")
    assert group_alerts(db_session, RUN_AT).grouped_alerts == 0  # idempotent
    assert "R03" not in fired and "R04" not in fired  # no root login; no login history
    again = run_detection(db_session, received + timedelta(minutes=3))
    assert again.created == 0  # idempotent on real data
