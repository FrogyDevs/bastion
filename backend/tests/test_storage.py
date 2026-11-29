"""Raw event storage, dedup, redaction, health and the silence check."""

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.audit import Actor, verify_chain
from app.core.tenancy import TENANT_OPTION, UNSCOPED_OPTION, UnscopedQueryError
from app.detect.engine import run_detection
from app.detect.rules.r10_defense_evasion import DefenseEvasion
from app.ingest.enrollment import add_server
from app.ingest.replay import fixture_lines
from app.ingest.sink import ReceivedMessage
from app.ingest.storage import (
    mark_silent_servers,
    server_health,
    store_batch,
    unknown_by_program,
)
from app.ingest.syslog import parse_syslog
from app.models import Alert, AuditEntry, Event, ParseStatus, RawEvent, Server, ServerStatus
from tests.conftest import TwoTenants
from tests.pki import REPO_ROOT

ADMIN = Actor.system("test")
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
FIXTURE_FILES = sorted((REPO_ROOT / "fixtures" / "linux").glob("*/*.log"))


def _active_server(session: Session, tenant_id: uuid.UUID, name: str = "web1") -> Server:
    server = add_server(session, tenant_id, name=name, actor=ADMIN)
    session.execute(
        update(Server)
        .where(Server.id == server.id)
        .values(status=ServerStatus.ACTIVE, enrolled_at=NOW - timedelta(hours=1)),
        execution_options={TENANT_OPTION: tenant_id},
    )
    session.refresh(server)
    return server


def _msg(server: Server, line: str, at: datetime = NOW) -> ReceivedMessage:
    return ReceivedMessage(
        tenant_id=server.tenant_id,
        server_id=server.id,
        connection_id="test",
        received_at=at,
        raw=line,
        truncated=False,
        original_size=len(line),
        parsed=parse_syslog(line, received_at=at),
    )


def _events(session: Session, tenant_id: uuid.UUID) -> list[RawEvent]:
    return list(
        session.scalars(
            select(RawEvent).order_by(RawEvent.id), execution_options={TENANT_OPTION: tenant_id}
        )
    )


LINE = (
    "<38>1 2026-11-29T11:59:00.000001+00:00 web1 sshd 42 - -  "
    "Failed password for root from 203.0.113.9 port 4242 ssh2"
)


def test_store_parses_and_maps_fields(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)
    stats = store_batch(db_session, [_msg(server, LINE)])
    assert stats.inserted == 1
    [ev] = _events(db_session, tenants.a.id)
    assert (ev.server_id, ev.program, ev.parser, ev.action) == (
        server.id,
        "sshd",
        "sshd",
        "login_failed",
    )
    assert ev.parse_status == ParseStatus.PARSED
    assert ev.fields["src_ip"] == "203.0.113.9" and ev.fields["src_port"] == 4242
    assert ev.event_time == datetime(2026, 11, 29, 11, 59, 0, 1, tzinfo=UTC)
    db_session.refresh(server)
    assert server.last_seen_at == NOW


def test_reingesting_same_lines_creates_no_duplicates(
    db_session: Session, tenants: TwoTenants
) -> None:
    server = _active_server(db_session, tenants.a.id)
    lines = list(fixture_lines(FIXTURE_FILES[:3]))
    first = store_batch(db_session, [_msg(server, x) for x in lines])
    again = store_batch(db_session, [_msg(server, x, NOW + timedelta(minutes=5)) for x in lines])
    unique = len(set(lines))
    assert first.inserted == unique
    assert again.inserted == 0 and again.duplicates == len(lines)
    assert len(_events(db_session, tenants.a.id)) == unique


def test_same_line_from_two_servers_is_two_events(db_session: Session, tenants: TwoTenants) -> None:
    a1 = _active_server(db_session, tenants.a.id, "web1")
    a2 = _active_server(db_session, tenants.a.id, "web2")
    store_batch(db_session, [_msg(a1, LINE), _msg(a2, LINE)])
    assert len(_events(db_session, tenants.a.id)) == 2


def test_secrets_are_redacted_before_storage(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)
    line = (
        "<86>1 2026-11-29T11:59:00Z web1 sudo - - -  alice : PWD=/srv ; USER=root ; "
        "COMMAND=/usr/bin/curl -H Authorization: Bearer abcdefghijklmnop12345 password=hunter2"
    )
    store_batch(db_session, [_msg(server, line)])
    [ev] = _events(db_session, tenants.a.id)
    assert "hunter2" not in ev.message and "abcdefghijklmnop12345" not in ev.message
    assert "hunter2" not in str(ev.fields) and "abcdefghijklmnop12345" not in str(ev.fields)
    assert ev.fields["cwd"] == "/srv"  # PWD is not a secret
    assert ev.action == "command"


def test_unknown_and_error_lines_are_kept(
    db_session: Session, tenants: TwoTenants, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.ingest.parsers as registry

    def broken(_: str) -> None:
        raise RuntimeError("parser bug")

    monkeypatch.setitem(registry.PARSERS, "su", broken)
    server = _active_server(db_session, tenants.a.id)
    batch = [
        _msg(server, "<13>1 2026-11-29T11:00:00Z web1 nginx - - - GET / 200"),
        _msg(server, "<13>1 2026-11-29T11:00:01Z web1 su - - - (to root) alice on pts/0"),
        _msg(server, "not syslog at all"),
        _msg(server, LINE),
    ]
    store_batch(db_session, batch)
    statuses = [e.parse_status for e in _events(db_session, tenants.a.id)]
    assert statuses == [
        ParseStatus.UNKNOWN,
        ParseStatus.ERROR,
        ParseStatus.UNKNOWN,
        ParseStatus.PARSED,
    ]
    counts = unknown_by_program(db_session, tenants.a.id, NOW - timedelta(days=1))
    assert ("nginx", "unknown", 1) in counts and ("su", "error", 1) in counts


def test_raw_events_are_tenant_isolated(db_session: Session, tenants: TwoTenants) -> None:
    a = _active_server(db_session, tenants.a.id)
    b = _active_server(db_session, tenants.b.id)
    store_batch(db_session, [_msg(a, LINE), _msg(b, LINE.replace("root", "bob"))])
    a_events = _events(db_session, tenants.a.id)
    b_events = _events(db_session, tenants.b.id)
    assert {e.server_id for e in a_events} == {a.id}
    assert {e.server_id for e in b_events} == {b.id}
    with pytest.raises(UnscopedQueryError):
        db_session.scalars(select(RawEvent)).all()


def test_silence_check_with_fake_clock(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)  # threshold 900 s
    store_batch(db_session, [_msg(server, LINE, at=NOW)])

    assert mark_silent_servers(db_session, NOW + timedelta(seconds=899)) == []
    assert mark_silent_servers(db_session, NOW + timedelta(seconds=901)) == [server.id]
    db_session.refresh(server)
    assert server.status == ServerStatus.SILENT

    # It sends again -> active again, audited.
    store_batch(
        db_session, [_msg(server, LINE.replace("4242", "4243"), at=NOW + timedelta(hours=1))]
    )
    db_session.refresh(server)
    assert server.status == ServerStatus.ACTIVE
    events = db_session.scalars(
        select(AuditEntry.event_type).order_by(AuditEntry.seq),
        execution_options={TENANT_OPTION: tenants.a.id},
    ).all()
    assert events[-2:] == ["server.silent", "server.resumed"]
    assert verify_chain(db_session, tenants.a.id).ok

    # Both are also events (source bastion) that rules read; R10 alerts on the silence.
    health = db_session.scalars(
        select(Event).where(Event.source == "bastion").order_by(Event.time),
        execution_options={TENANT_OPTION: tenants.a.id},
    ).all()
    assert [(e.type, e.server_id) for e in health] == [
        ("server_silent", server.id),
        ("server_resumed", server.id),
    ]
    assert health[0].details["quiet_s"] == 901
    run_detection(db_session, NOW + timedelta(hours=1), rules=(DefenseEvasion(),))
    alert = db_session.scalars(select(Alert), execution_options={TENANT_OPTION: tenants.a.id}).one()
    assert (alert.rule_id, alert.title) == ("R10", "Server silent for 15 min")


def test_silence_check_ignores_pending_and_revoked(
    db_session: Session, tenants: TwoTenants
) -> None:
    pending = add_server(db_session, tenants.a.id, name="new", actor=ADMIN)
    revoked = _active_server(db_session, tenants.a.id, "old")
    db_session.execute(
        update(Server).where(Server.id == revoked.id).values(status=ServerStatus.REVOKED),
        execution_options={TENANT_OPTION: tenants.a.id},
    )
    assert mark_silent_servers(db_session, NOW + timedelta(days=30)) == []
    statuses = {
        s.name: s.status
        for s in db_session.scalars(select(Server), execution_options={UNSCOPED_OPTION: True})
        if s.id in {pending.id, revoked.id}
    }
    assert statuses == {"new": ServerStatus.PENDING, "old": ServerStatus.REVOKED}


def test_server_health(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)
    batch = [
        _msg(server, LINE.replace("4242", str(p)), at=NOW - timedelta(minutes=1)) for p in range(30)
    ] + [_msg(server, f"<13>1 2026-11-29T11:00:0{i}Z web1 nginx - - - x{i}") for i in range(3)]
    store_batch(db_session, batch)
    [h] = server_health(db_session, tenants.a.id, NOW, window_s=600)
    assert (h.name, h.messages, h.unknown, h.errors) == ("web1", 33, 3, 0)
    assert h.per_minute == pytest.approx(3.3)
    assert h.parse_failure_rate == pytest.approx(3 / 33)
    assert server_health(db_session, tenants.b.id, NOW) == []


def test_full_fixture_ingest(db_session: Session, tenants: TwoTenants, tmp_path: Path) -> None:
    server = _active_server(db_session, tenants.a.id)
    lines = list(fixture_lines(FIXTURE_FILES))
    stats = store_batch(db_session, [_msg(server, x) for x in lines])
    assert stats.by_status["error"] == 0
    assert stats.by_status["parsed"] == len(lines)  # every fixture line is understood
    actions = {e.action for e in _events(db_session, tenants.a.id)}
    for expected in (
        "login_failed",
        "invalid_user",
        "login_success",
        "auth_failure",
        "not_in_sudoers",
        "su_failed",
        "user_created",
        "group_member_added",
        "job_run",
        "package_install",
        "unit_started",
        "packet_logged",
        "audit_execve",
    ):
        assert expected in actions, expected
