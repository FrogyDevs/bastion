"""WP-13: alerts to incidents. Multi-stage scenarios, lifecycle, isolation."""

import itertools
import random
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import cli
from app.audit import Actor, verify_chain
from app.core.config import Settings
from app.core.repositories import SettingRepository
from app.core.tenancy import TENANT_OPTION
from app.detect.base import Severity
from app.detect.incidents import (
    AlertRef,
    GroupingConfig,
    IncidentNotFoundError,
    InvalidTransitionError,
    assign,
    change_status,
    group_alerts,
    incident_with_alerts,
    summarize,
)
from app.models import Alert, AlertStatus, AuditEntry, Incident, IncidentStatus
from tests.conftest import TwoTenants
from tests.test_storage import _active_server

T0 = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
M = timedelta(minutes=1)
H = timedelta(hours=1)
WEB = uuid.UUID("00000000-0000-0000-0000-0000000000a1")
DB = uuid.UUID("00000000-0000-0000-0000-0000000000b2")
ATTACKER = "203.0.113.11"
ADMIN = Actor.user(uuid.UUID("00000000-0000-0000-0000-00000000ad01"))
_ids = itertools.count(1)


def ref(
    rule: str, sev: Severity, at: timedelta, server: uuid.UUID = WEB, **entities: Any
) -> AlertRef:
    return AlertRef(
        next(_ids),
        rule,
        sev,
        f"{rule} alert",
        T0 + at,
        T0 + at,
        server,
        {"servers": [str(server)], **entities},
    )


def takeover(server: uuid.UUID = WEB, ip: str = ATTACKER) -> list[AlertRef]:
    """Brute force -> successful login -> new sudoer -> new cron job."""
    return [
        ref("R01", Severity.MEDIUM, 0 * M, server, src_ip=ip, users=["admin", "alice", "pi"]),
        ref("R02", Severity.HIGH, 5 * M, server, src_ip=ip, user="alice"),
        ref("R06", Severity.HIGH, 20 * M, server, user="mallory", by_user="alice"),
        ref("R09", Severity.MEDIUM, 40 * M, server, user="mallory", by_user="mallory"),
    ]


CFG = GroupingConfig()


# --- pure scenarios --------------------------------------------------------------------------
def test_account_takeover_chain_is_one_escalated_incident() -> None:
    [group] = assign([], takeover(), CFG)
    s = summarize(group.alerts)
    assert s.stages == [
        "credential_access",
        "initial_access",
        "privilege_escalation",
        "persistence",
    ]
    assert (s.base_severity, s.severity) == (Severity.HIGH, Severity.CRITICAL)
    assert s.title == (
        "Possible compromise of alice: credential access → login → privilege escalation"
        " → persistence"
    )
    assert s.entities["src_ips"] == [ATTACKER] and s.entities["users"] == ["alice", "mallory"]
    assert "admin" not in s.entities["users"]  # accounts only *tried* are not subjects
    assert s.alert_count == 4


def test_entry_plus_one_post_stage_raises_one_level() -> None:
    alerts = takeover()[:3]  # brute force, login, sudoer
    s = summarize(assign([], alerts, CFG)[0].alerts)
    assert s.severity == Severity.CRITICAL and s.base_severity == Severity.HIGH
    pre_only = summarize(assign([], takeover()[:2], CFG)[0].alerts)
    assert pre_only.severity == Severity.HIGH  # no post-compromise stage: no escalation
    assert pre_only.title == "R02 alert (+1 related)"


def test_unrelated_alerts_stay_separate() -> None:
    alerts = [
        *takeover(),
        # Same kind of attack from another address on another server.
        ref("R01", Severity.MEDIUM, 10 * M, DB, src_ip="198.51.100.7"),
        # New user on the other server, hours later, nothing shared.
        ref("R05", Severity.MEDIUM, 5 * H, DB, user="backup"),
        # Same server but hours later and nothing else in common.
        ref("R11", Severity.LOW, 6 * H, WEB),
        # Same address, but four days later (outside window and span).
        ref("R01", Severity.MEDIUM, 96 * H, WEB, src_ip=ATTACKER),
    ]
    groups = assign([], alerts, CFG)
    sizes = sorted(len(g.alerts) for g in groups)
    assert sizes == [1, 1, 1, 1, 4]


def test_same_ip_links_across_servers_and_server_window_links_userless_alerts() -> None:
    spray_db = ref("R01", Severity.MEDIUM, 2 * M, DB, src_ip=ATTACKER)
    silence = ref("R10", Severity.MEDIUM, 50 * M, WEB)  # no user or ip: server window
    [group] = assign([], [*takeover(), spray_db, silence], CFG)
    assert len(group.alerts) == 6
    assert summarize(group.alerts).entities["servers"] == sorted([str(WEB), str(DB)])
    no_server_links = GroupingConfig(server_window_minutes=0)
    assert len(assign([], [*takeover(), silence], no_server_links)) == 2


def test_grouping_is_deterministic_in_any_order() -> None:
    alerts = [*takeover(), *takeover(DB, "198.51.100.7"), ref("R11", Severity.LOW, 9 * H, WEB)]
    expected = sorted(sorted(a.id for a in g.alerts) for g in assign([], alerts, CFG))
    for seed in range(5):
        shuffled = alerts[:]
        random.Random(seed).shuffle(shuffled)  # noqa: S311 - test ordering, not crypto
        got = sorted(sorted(a.id for a in g.alerts) for g in assign([], shuffled, CFG))
        assert got == expected
    s1 = summarize(assign([], alerts[:4], CFG)[0].alerts)
    s2 = summarize(assign([], list(reversed(alerts[:4])), CFG)[0].alerts)
    assert s1 == s2


def test_max_span_starts_a_new_incident() -> None:
    # One address keeps attacking every 20 hours; the chain is cut after 72 hours.
    alerts = [ref("R01", Severity.MEDIUM, i * 20 * H, src_ip=ATTACKER) for i in range(6)]
    groups = assign([], alerts, CFG)
    assert [len(g.alerts) for g in groups] == [4, 2]


# --- database --------------------------------------------------------------------------------
def _store(
    session: Session, tenant_id: uuid.UUID, refs: list[AlertRef], server_id: uuid.UUID
) -> list[Alert]:
    rows = []
    for r in refs:
        a = Alert(
            tenant_id=tenant_id,
            rule_id=r.rule_id,
            rule_version=1,
            dedup_key=f"k{r.id}",
            severity=r.severity,
            title=r.title,
            server_id=server_id,
            first_seen=r.first_seen,
            last_seen=r.last_seen,
            event_count=1,
            evidence_event_ids=[],
            entities={**r.entities, "servers": [str(server_id)]},
        )
        session.add(a)
        rows.append(a)
    session.flush()
    return rows


def _incidents(session: Session, tenant_id: uuid.UUID) -> list[Incident]:
    return list(
        session.scalars(
            select(Incident).order_by(Incident.first_seen),
            execution_options={TENANT_OPTION: tenant_id},
        )
    )


def _audit_types(session: Session, tenant_id: uuid.UUID) -> list[str]:
    return list(
        session.scalars(
            select(AuditEntry.event_type)
            .where(AuditEntry.event_type.like("incident.%"))
            .order_by(AuditEntry.seq),
            execution_options={TENANT_OPTION: tenant_id},
        )
    )


def test_db_grouping_over_runs_is_idempotent_and_audited(
    db_session: Session, tenants: TwoTenants
) -> None:
    server = _active_server(db_session, tenants.a.id)
    chain = takeover()
    _store(db_session, tenants.a.id, chain[:2], server.id)
    first = group_alerts(db_session, T0 + H)
    [incident] = _incidents(db_session, tenants.a.id)
    assert (first.created, incident.severity, incident.alert_count) == (1, Severity.HIGH, 2)

    # The rest of the attack shows up in a later detection run.
    _store(db_session, tenants.a.id, chain[2:], server.id)
    second = group_alerts(db_session, T0 + 2 * H)
    db_session.refresh(incident)
    assert (second.created, second.updated) == (0, 1)
    assert (incident.severity, incident.alert_count) == (Severity.CRITICAL, 4)
    assert incident.title.startswith("Possible compromise of alice")

    again = group_alerts(db_session, T0 + 3 * H)
    assert (again.created, again.updated, again.grouped_alerts) == (0, 0, 0)
    assert _audit_types(db_session, tenants.a.id) == [
        "incident.created",
        "incident.alert_added",
        "incident.escalated",
    ]
    assert verify_chain(db_session, tenants.a.id).ok


def test_grown_alert_refreshes_incident(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)
    [brute] = _store(db_session, tenants.a.id, takeover()[:1], server.id)
    group_alerts(db_session, T0 + H)
    brute.last_seen = T0 + 30 * M  # the detection engine grew the alert
    brute.severity = Severity.HIGH
    stats = group_alerts(db_session, T0 + 2 * H)
    [incident] = _incidents(db_session, tenants.a.id)
    assert stats.updated == 1
    assert (incident.last_seen, incident.severity) == (T0 + 30 * M, Severity.HIGH)


def test_lifecycle_transitions_audit_and_close_alerts(
    db_session: Session, tenants: TwoTenants
) -> None:
    server = _active_server(db_session, tenants.a.id)
    alerts = _store(db_session, tenants.a.id, takeover(), server.id)
    group_alerts(db_session, T0 + H)
    [incident] = _incidents(db_session, tenants.a.id)

    change_status(
        db_session,
        tenants.a.id,
        incident.id,
        IncidentStatus.INVESTIGATING,
        actor=ADMIN,
        note="looking",
    )
    change_status(
        db_session,
        tenants.a.id,
        incident.id,
        IncidentStatus.RESOLVED,
        actor=ADMIN,
        note="reset alice's password, removed mallory",
    )
    assert {a.status for a in alerts} == {AlertStatus.CLOSED}
    with pytest.raises(InvalidTransitionError):
        change_status(db_session, tenants.a.id, incident.id, IncidentStatus.NEW, actor=ADMIN)
    with pytest.raises(InvalidTransitionError):
        change_status(db_session, tenants.a.id, incident.id, IncidentStatus.RESOLVED, actor=ADMIN)

    # A resolved incident takes no new alerts: the attacker coming back is a new incident.
    _store(
        db_session,
        tenants.a.id,
        [ref("R02", Severity.HIGH, 50 * M, src_ip=ATTACKER, user="alice")],
        server.id,
    )
    group_alerts(db_session, T0 + 2 * H)
    assert len(_incidents(db_session, tenants.a.id)) == 2

    change_status(
        db_session,
        tenants.a.id,
        incident.id,
        IncidentStatus.INVESTIGATING,
        actor=ADMIN,
        note="reopened",
    )
    assert {a.status for a in alerts} == {AlertStatus.OPEN}
    entries = db_session.scalars(
        select(AuditEntry)
        .where(AuditEntry.event_type == "incident.status_changed")
        .order_by(AuditEntry.seq),
        execution_options={TENANT_OPTION: tenants.a.id},
    ).all()
    assert [(e.payload["from"], e.payload["to"]) for e in entries] == [
        ("new", "investigating"),
        ("investigating", "resolved"),
        ("resolved", "investigating"),
    ]
    assert entries[1].actor_type == "user" and entries[1].payload["note"].startswith("reset")


def test_tenant_isolation(db_session: Session, tenants: TwoTenants) -> None:
    a_server = _active_server(db_session, tenants.a.id)
    b_server = _active_server(db_session, tenants.b.id, "b-web")
    # Same attacker address in both tenants must not join tenant A's incident.
    _store(db_session, tenants.a.id, takeover()[:2], a_server.id)
    _store(db_session, tenants.b.id, takeover()[:1], b_server.id)
    group_alerts(db_session, T0 + H)
    [a_inc] = _incidents(db_session, tenants.a.id)
    [b_inc] = _incidents(db_session, tenants.b.id)
    assert (a_inc.alert_count, b_inc.alert_count) == (2, 1)
    assert a_inc.tenant_id == tenants.a.id and b_inc.tenant_id == tenants.b.id
    with pytest.raises(IncidentNotFoundError):
        incident_with_alerts(db_session, tenants.b.id, a_inc.id)
    with pytest.raises(IncidentNotFoundError):
        change_status(db_session, tenants.b.id, a_inc.id, IncidentStatus.RESOLVED, actor=ADMIN)
    _, alerts = incident_with_alerts(db_session, tenants.a.id, a_inc.id)
    assert {a.tenant_id for a in alerts} == {tenants.a.id}


def test_tenant_config_and_invalid_config(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)
    chain = takeover()
    chain[2] = ref("R06", Severity.HIGH, 5 * H, user="mallory", by_user="alice")
    SettingRepository(db_session, tenants.a.id).set_value("incidents", {"window_hours": 1})
    _store(db_session, tenants.a.id, chain, server.id)
    group_alerts(db_session, T0 + 6 * H)
    assert len(_incidents(db_session, tenants.a.id)) == 2  # R06 five hours later: own incident

    SettingRepository(db_session, tenants.b.id).set_value("incidents", {"window_hours": "x"})
    b_server = _active_server(db_session, tenants.b.id, "b-web")
    _store(db_session, tenants.b.id, takeover(), b_server.id)
    group_alerts(db_session, T0 + 6 * H)  # invalid setting: defaults, no crash
    assert len(_incidents(db_session, tenants.b.id)) == 1


def test_cli_incidents(db_session: Session, tenants: TwoTenants, settings: Settings) -> None:
    server = _active_server(db_session, tenants.a.id)
    _store(db_session, tenants.a.id, takeover(), server.id)
    group_alerts(db_session, T0 + H)
    [incident] = _incidents(db_session, tenants.a.id)
    slug = tenants.a.slug
    listing = cli.run(["incidents", "list", "--tenant", slug], settings, db_session)
    assert f"{incident.id}\tcritical\tnew\t4\tcredential_access,initial_access," in listing
    shown = cli.run(
        ["incidents", "show", "--tenant", slug, "--id", str(incident.id)], settings, db_session
    )
    assert "critical (from high)" in shown and shown.count("\n  2026-") == 4
    out = cli.run(
        [
            "incidents",
            "status",
            "--tenant",
            slug,
            "--id",
            str(incident.id),
            "--to",
            "false_positive",
            "--note",
            "pentest",
        ],
        settings,
        db_session,
    )
    assert out.endswith("is now false_positive")
    with pytest.raises(InvalidTransitionError):
        cli.run(
            ["incidents", "status", "--tenant", slug, "--id", str(incident.id), "--to", "resolved"],
            settings,
            db_session,
        )
    with pytest.raises(IncidentNotFoundError):
        cli.run(
            ["incidents", "show", "--tenant", tenants.b.slug, "--id", str(incident.id)],
            settings,
            db_session,
        )
