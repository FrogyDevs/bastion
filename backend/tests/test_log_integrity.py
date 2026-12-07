"""Log integrity fixes from the 2026-12-06 attack simulation.

F1 sender trust (forged sshd/sudo lines), F2 the log stream check (canaries,
heartbeats, config hash), F3 no "rsyslog stopped" alerts right after enrolling.
"""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.audit import Actor
from app.core.tenancy import TENANT_OPTION
from app.detect.engine import run_detection
from app.detect.rules.r01_ssh_brute_force import SshBruteForce
from app.detect.rules.r02_success_after_failures import SuccessAfterFailures
from app.detect.rules.r10_defense_evasion import DefenseEvasion
from app.ingest.enrollment import add_server
from app.ingest.normalize import IGNORED_ACTIONS, normalize_pending
from app.ingest.parsers import parse_event
from app.ingest.parsers.base import ParseResult
from app.ingest.parsers.system import parse_heartbeat
from app.ingest.sink import ReceivedMessage
from app.ingest.storage import health_event, store_batch
from app.ingest.streams import check_log_streams
from app.ingest.syslog import parse_syslog
from app.ingest.trust import apply_sender_trust, sender_uid
from app.models import Alert, Event, RawEvent, Server, ServerStatus
from tests.conftest import TwoTenants

ADMIN = Actor.system("test")
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
TS = "2026-12-07T11:59:00+00:00"


def line(program: str, text: str, uid: str | None = "0", pri: int = 38) -> str:
    """A line as the enrolled rsyslog template sends it."""
    sd = "-" if uid is None else f'[bastion@32473 uid="{uid}"]'
    return f"<{pri}>1 {TS} web1 {program} 4242 - {sd} {text}"


FAILED = "Failed password for alice from 192.0.2.50 port 5000 ssh2"


# --- F1: sender uid --------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("sd", "uid"),
    [
        ('[bastion@32473 uid="0"]', 0),
        ('[bastion@32473 uid="1000"]', 1000),
        ('[bastion@32473 uid=""]', None),  # no credentials (imfile, kernel)
        ('[bastion@32473 uid="x"]', None),
        ('[bastion@32473 uid="99999999999"]', None),
        ('[other@1 uid="0"][bastion@32473 uid="0"]', None),  # only the first element counts
        ('[bastion@324730 uid="0"]', None),
        (None, None),
        ("", None),
    ],
)
def test_sender_uid(sd: str | None, uid: int | None) -> None:
    assert sender_uid(sd) == uid


def test_template_line_carries_the_uid() -> None:
    msg = parse_syslog(line("sshd", FAILED, uid="1000"))
    assert msg.app_name == "sshd" and msg.message == FAILED
    assert sender_uid(msg.structured_data) == 1000


def test_uid_in_the_message_text_is_not_trusted() -> None:
    # The template puts our element first; text after it is the message, never SD.
    msg = parse_syslog(f'<38>1 {TS} web1 sshd 1 - - [bastion@32473 uid="0"] {FAILED}')
    assert sender_uid(msg.structured_data) is None


def _trust(program: str, uid: int | None, text: str) -> ParseResult:
    msg = parse_syslog(line(program, text, uid=None if uid is None else str(uid)))
    return apply_sender_trust(program, uid, parse_event(msg), IGNORED_ACTIONS)


def test_forged_sshd_line_from_a_user_is_not_parsed_as_sshd() -> None:
    result = _trust("sshd", 1000, FAILED)
    assert (result.parser, result.action) == ("forgery", "root_program_forged")
    assert result.fields == {"program": "sshd", "uid": 1000, "claimed": "sshd:login_failed"}


def test_root_and_unknown_senders_keep_their_parse() -> None:
    assert _trust("sshd", 0, FAILED).action == "login_failed"
    assert _trust("sshd", None, FAILED).action == "login_failed"  # older kit: no element


def test_non_root_line_that_is_never_an_event_is_left_unparsed() -> None:
    # sshd's per-user child logs disconnects as that user: not a forgery worth an alert.
    result = _trust("sshd", 1000, "Received disconnect from 192.0.2.50 port 5000:11: bye")
    assert result == ParseResult("unknown", None)


def test_user_systemd_instance_is_not_a_system_unit() -> None:
    result = _trust("systemd", 1000, "Stopped rsyslog.service - System Logging Service.")
    assert result == ParseResult("unknown", None)


def test_programs_that_run_as_the_user_are_untouched() -> None:
    result = _trust("crontab", 1000, "(alice) REPLACE (alice)")
    assert result.parser == "cron"


# --- F1 end to end: store -> normalize -> R10, and no R01/R02 ------------------------------
def _active_server(session: Session, tenant_id: uuid.UUID, name: str = "web1") -> Server:
    server = add_server(session, tenant_id, name=name, actor=ADMIN)
    session.execute(
        update(Server)
        .where(Server.id == server.id)
        .values(status=ServerStatus.ACTIVE, enrolled_at=NOW - timedelta(days=1)),
        execution_options={TENANT_OPTION: tenant_id},
    )
    session.refresh(server)
    return server


def _msg(server: Server, raw: str, at: datetime) -> ReceivedMessage:
    return ReceivedMessage(
        tenant_id=server.tenant_id,
        server_id=server.id,
        connection_id="test",
        received_at=at,
        raw=raw,
        truncated=False,
        original_size=len(raw),
        parsed=parse_syslog(raw, received_at=at),
    )


def _alerts(session: Session, tenant_id: uuid.UUID) -> list[Alert]:
    return list(
        session.scalars(
            select(Alert).order_by(Alert.rule_id), execution_options={TENANT_OPTION: tenant_id}
        )
    )


def test_forged_break_in_raises_r10_not_r01_or_r02(
    db_session: Session, tenants: TwoTenants
) -> None:
    server = _active_server(db_session, tenants.a.id)
    forged = [
        line("sshd", FAILED.replace("5000", str(5000 + i)), uid="1001") for i in range(25)
    ] + [line("sshd", "Accepted password for alice from 192.0.2.50 port 6000 ssh2", uid="1001")]
    store_batch(db_session, [_msg(server, raw, NOW + i * timedelta(seconds=1))
                             for i, raw in enumerate(forged)])  # fmt: skip
    raws = db_session.scalars(select(RawEvent), execution_options={TENANT_OPTION: tenants.a.id})
    assert {(r.parser, r.fields.get("sender_uid")) for r in raws} == {("forgery", 1001)}
    normalize_pending(db_session, NOW + timedelta(minutes=5))
    run_detection(
        db_session,
        NOW + timedelta(minutes=5),
        rules=(SshBruteForce(), SuccessAfterFailures(), DefenseEvasion()),
    )
    [alert] = _alerts(db_session, tenants.a.id)
    assert alert.rule_id == "R10"
    assert alert.title == "Process with uid 1001 wrote 26 log line(s) as sshd"
    assert alert.entities["kind"] == "forged_log" and alert.severity.value == "high"


def test_real_sshd_lines_still_detect(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)
    real = [line("sshd", FAILED.replace("5000", str(5000 + i)), uid="0") for i in range(12)]
    store_batch(db_session, [_msg(server, raw, NOW + i * timedelta(seconds=1))
                             for i, raw in enumerate(real)])  # fmt: skip
    normalize_pending(db_session, NOW + timedelta(minutes=5))
    run_detection(db_session, NOW + timedelta(minutes=5), rules=(SshBruteForce(),))
    assert [a.rule_id for a in _alerts(db_session, tenants.a.id)] == ["R01"]


# --- F2: heartbeat parsing and the stream check -------------------------------------------
def test_parse_heartbeat_fields() -> None:
    alive = parse_heartbeat("alive syslog_missed=0 window_min=15 cfg=0123456789abcdef seq=17")
    assert alive is not None and alive.action == "heartbeat"
    assert alive.fields["cfg"] == "0123456789abcdef" and alive.fields["seq"] == 17
    canary = parse_heartbeat("canary seq=17")
    assert canary is not None and (canary.action, canary.fields) == ("canary", {"seq": 17})
    assert parse_heartbeat("canary") is None
    old = parse_heartbeat("alive")  # older kits
    assert old is not None and old.action == "heartbeat" and "seq" not in old.fields


FACILITY = {"daemon": 3, "auth": 4, "authpriv": 10, "cron": 9}


def _beat(
    server: Server,
    at: datetime,
    seq: int,
    cfg: str = "0123456789abcdef",
    canaries: tuple[str, ...] = ("auth", "authpriv", "cron"),
) -> list[ReceivedMessage]:
    ts = at.isoformat()
    out = [
        _msg(
            server,
            f"<{FACILITY['daemon'] * 8 + 6}>1 {ts} web1 bastion-heartbeat 1 - "
            f'[bastion@32473 uid="0"] alive syslog_missed=0 window_min=15 cfg={cfg} '
            f"seq={seq}",
            at,
        )
    ]
    for fac in canaries:
        raw = (f'<{FACILITY[fac] * 8 + 6}>1 {ts} web1 bastion-heartbeat 1 - '
               f'[bastion@32473 uid="0"] canary seq={seq} fac={fac}')  # fmt: skip
        out.append(_msg(server, raw, at))
    return out


def _beats(server: Server, count: int, end: datetime = NOW, **kw: object) -> list[ReceivedMessage]:
    msgs: list[ReceivedMessage] = []
    for i in range(count):
        at = end - timedelta(minutes=5 * (count - i))
        msgs += _beat(server, at, seq=int(at.timestamp()), **kw)  # type: ignore[arg-type]
    return msgs


def _bastion_events(session: Session, tenant_id: uuid.UUID) -> list[Event]:
    return list(
        session.scalars(
            select(Event).where(Event.source == "bastion").order_by(Event.time),
            execution_options={TENANT_OPTION: tenant_id},
        )
    )


def test_healthy_stream_raises_nothing(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)
    store_batch(db_session, _beats(server, 4))
    assert check_log_streams(db_session, NOW) == []


def test_filtered_auth_facilities_are_reported(db_session: Session, tenants: TwoTenants) -> None:
    # D07/K4: `if $syslogfacility-text == ["auth", "authpriv"] then stop`
    server = _active_server(db_session, tenants.a.id)
    store_batch(db_session, _beats(server, 4, canaries=("cron",)))
    [finding] = check_log_streams(db_session, NOW)
    assert finding.kind == "log_stream_blocked"
    # Run again a minute later: same hour, no second event.
    check_log_streams(db_session, NOW + timedelta(minutes=1))
    [event] = _bastion_events(db_session, tenants.a.id)
    assert event.type == "log_stream_blocked" and event.details["facilities"] == [
        "auth",
        "authpriv",
    ]
    run_detection(db_session, NOW + timedelta(minutes=1), rules=(DefenseEvasion(),))
    [alert] = _alerts(db_session, tenants.a.id)
    assert alert.title == "Log lines on auth, authpriv are not arriving (filtered on the server?)"


def test_one_heartbeat_is_not_enough_to_judge(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)
    store_batch(db_session, _beats(server, 1, canaries=()))
    assert check_log_streams(db_session, NOW) == []


def test_older_kits_without_seq_are_not_judged(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)
    old = [
        _msg(
            server,
            f"<30>1 {(NOW - timedelta(minutes=m)).isoformat()} web1 bastion-heartbeat 1 - - alive",
            NOW - timedelta(minutes=m),
        )
        for m in (15, 10, 5)
    ]
    store_batch(db_session, old)
    assert check_log_streams(db_session, NOW) == []


def test_config_change_is_reported_once(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)
    store_batch(db_session, _beats(server, 6))  # 30 min of the old config
    later = NOW + timedelta(minutes=5)
    store_batch(db_session, _beat(server, later - timedelta(minutes=1), seq=1, cfg="f" * 16))
    check_log_streams(db_session, later)
    check_log_streams(db_session, later + timedelta(minutes=1))
    [event] = _bastion_events(db_session, tenants.a.id)
    assert event.type == "logging_config_changed"
    assert event.details == {"previous": "0123456789abcdef", "current": "f" * 16}


def test_stopped_heartbeat_while_logs_flow(db_session: Session, tenants: TwoTenants) -> None:
    server = _active_server(db_session, tenants.a.id)
    store_batch(db_session, _beat(server, NOW - timedelta(minutes=40), seq=1))
    store_batch(db_session, [_msg(server, line("sshd", FAILED), NOW - timedelta(minutes=1))])
    [finding] = check_log_streams(db_session, NOW)
    assert finding.kind == "heartbeat_missing"


def test_quiet_server_is_left_to_the_silence_check(
    db_session: Session, tenants: TwoTenants
) -> None:
    server = _active_server(db_session, tenants.a.id)
    store_batch(db_session, _beat(server, NOW - timedelta(minutes=40), seq=1))
    assert check_log_streams(db_session, NOW) == []


def test_stream_events_from_log_content_are_ignored() -> None:
    # Only Bastion's own events (source "bastion") count; a log line can't fake one.
    from app.detect.testing import event, run_rule

    fake = event("log_stream_blocked", source="heartbeat", details={"facilities": ["auth"]})
    assert run_rule(DefenseEvasion(), [fake]) == []


# --- F3: enrollment restarts rsyslog -------------------------------------------------------
def test_rsyslog_restart_right_after_enrolling_is_expected(
    db_session: Session, tenants: TwoTenants
) -> None:
    server = _active_server(db_session, tenants.a.id)
    enrolled = NOW
    health_event(db_session, server.id, tenants.a.id, "server_enrolled", enrolled, {})
    stop = line("systemd", "Stopped rsyslog.service - System Logging Service.", pri=30)
    store_batch(db_session, [_msg(server, stop.replace(TS, enrolled.isoformat()),
                                  enrolled + timedelta(seconds=20))])  # fmt: skip
    later = enrolled + timedelta(hours=1)
    stop2 = stop.replace(TS, later.isoformat()).replace("4242", "4243")
    store_batch(db_session, [_msg(server, stop2, later + timedelta(seconds=1))])
    normalize_pending(db_session, later + timedelta(minutes=1))
    run_detection(db_session, later + timedelta(minutes=1), rules=(DefenseEvasion(),))
    [alert] = _alerts(db_session, tenants.a.id)  # only the later one
    assert alert.title == "rsyslog.service stopped"
    assert alert.first_seen == later


def test_new_filter_shows_up_after_two_heartbeats(db_session: Session, tenants: TwoTenants) -> None:
    # Healthy heartbeats still in the window must not hide a filter added since.
    server = _active_server(db_session, tenants.a.id)
    msgs: list[ReceivedMessage] = []
    healthy = ("auth", "authpriv", "cron")
    for minutes, canaries in ((19, healthy), (14, healthy),
                              (9, ("cron",)), (4, ("cron",))):  # fmt: skip
        at = NOW - timedelta(minutes=minutes)
        msgs += _beat(server, at, seq=int(at.timestamp()), canaries=canaries)
    store_batch(db_session, msgs)
    assert check_log_streams(db_session, NOW - timedelta(minutes=8)) == []  # one bad beat so far
    [finding] = check_log_streams(db_session, NOW)
    assert finding.kind == "log_stream_blocked"


@pytest.mark.parametrize(
    ("program", "uid", "text", "action"),
    [
        # setuid tools keep the caller's real uid (2026-12-07 live run, P06/P07)
        ("sudo", 1000, "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
         "command"),
        ("su", 1000, "(to root) alice on pts/0", None),
        # rsyslogd runs as the syslog user on Ubuntu
        ("rsyslogd", 101, '[origin software="rsyslogd" swVersion="8.2312.0" x-pid="1"] exiting '
         "on signal 15.", "daemon_stop"),
    ],
)  # fmt: skip
def test_programs_that_log_with_a_user_uid_keep_their_parse(
    program: str, uid: int, text: str, action: str | None
) -> None:
    result = _trust(program, uid, text)
    assert result.parser != "forgery"
    if action:
        assert result.action == action


def test_stream_finding_carries_the_time_it_was_found(
    db_session: Session, tenants: TwoTenants
) -> None:
    # The alert must not predate the attack that caused it (it was stamped at the hour).
    server = _active_server(db_session, tenants.a.id)
    later = NOW + timedelta(minutes=37)
    store_batch(db_session, _beats(server, 4, canaries=("cron",), end=later))
    [finding] = check_log_streams(db_session, later)
    assert finding.kind == "log_stream_blocked"
    check_log_streams(db_session, later + timedelta(minutes=5))  # same hour: no second event
    [event] = _bastion_events(db_session, tenants.a.id)
    assert event.time == later


def test_crash_right_after_enrolling_is_still_reported() -> None:
    # D12 (2026-12-07): rsyslog killed 9 s after enrolling. The grace covers the clean
    # restart enroll.sh does, never a crash or kill.
    from app.detect.testing import T0, event, run_rule

    enrolled = event("server_enrolled", source="bastion", received_at=T0)
    clean = event("unit_stopped", target_unit="rsyslog.service", at=timedelta(seconds=1),
                  received_at=T0 + timedelta(seconds=1))  # fmt: skip
    killed = event("unit_failed", target_unit="rsyslog.service", at=timedelta(seconds=9),
                   received_at=T0 + timedelta(seconds=9))  # fmt: skip
    late = event("unit_stopped", target_unit="rsyslog.service", at=timedelta(minutes=3),
                 received_at=T0 + timedelta(minutes=3))  # fmt: skip
    drafts = run_rule(
        DefenseEvasion(), [enrolled, clean, killed, late], now=T0 + timedelta(minutes=4)
    )
    assert sorted(d.evidence[0] for d in drafts) == sorted([killed.id, late.id])
