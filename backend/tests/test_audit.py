"""Audit log: hash chaining, tamper detection, append-only enforcement, redaction."""

from collections.abc import Iterator
from contextlib import contextmanager

import pytest
from sqlalchemy import Connection, select, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import Session

from app.audit import Actor, AuditError, EventType, entry_count, record, verify_chain
from app.audit.log import GENESIS_HASH
from app.core.tenancy import TENANT_OPTION
from app.models import AuditEntry
from tests.conftest import TwoTenants


def _write(session: Session, tenants: TwoTenants, n: int = 3) -> list[AuditEntry]:
    return [
        record(
            session,
            tenants.a.id,
            actor=Actor.user("admin-1") if i % 2 else Actor.system("worker"),
            event_type=EventType.SETTINGS_CHANGED,
            target=f"setting:{i}",
            payload={"key": f"k{i}", "new": i, "ratio": 0.5, "nested": {"list": [1, "two"]}},
        )
        for i in range(n)
    ]


@contextmanager
def savepoint(conn: Connection) -> Iterator[None]:
    """Run a statement expected to fail without aborting the test transaction."""
    conn.exec_driver_sql("SAVEPOINT expect_failure")
    try:
        yield
    finally:
        conn.exec_driver_sql("ROLLBACK TO SAVEPOINT expect_failure")


# --- chaining -------------------------------------------------------------------


def test_entries_are_chained(db_session: Session, tenants: TwoTenants) -> None:
    entries = _write(db_session, tenants)
    assert [e.seq for e in entries] == [1, 2, 3]
    assert entries[0].previous_hash == GENESIS_HASH
    assert entries[1].previous_hash == entries[0].hash
    assert entries[2].previous_hash == entries[1].hash
    assert len({e.hash for e in entries}) == 3


def test_verify_chain_ok_after_reload(db_session: Session, tenants: TwoTenants) -> None:
    _write(db_session, tenants, n=5)
    db_session.expire_all()  # force values to come back from the database
    status = verify_chain(db_session, tenants.a.id)
    assert status.ok, status
    assert status.entries == 5


def test_empty_chain_is_ok(db_session: Session, tenants: TwoTenants) -> None:
    assert verify_chain(db_session, tenants.a.id).ok
    assert verify_chain(db_session, tenants.a.id).entries == 0


def test_tenant_chains_are_independent(db_session: Session, tenants: TwoTenants) -> None:
    _write(db_session, tenants, n=2)
    b1 = record(db_session, tenants.b.id, actor=Actor.system(), event_type=EventType.TENANT_CREATED)
    assert b1.seq == 1
    assert b1.previous_hash == GENESIS_HASH
    assert entry_count(db_session, tenants.a.id) == 2
    assert entry_count(db_session, tenants.b.id) == 1


# --- tampering ------------------------------------------------------------------


def _tamper(session: Session, sql: str) -> None:
    """Simulate an attacker with superuser access who bypasses the trigger."""
    conn = session.connection()
    conn.exec_driver_sql("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete")
    conn.exec_driver_sql(sql)
    conn.exec_driver_sql("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete")
    session.expire_all()


def test_altered_payload_breaks_chain(db_session: Session, tenants: TwoTenants) -> None:
    _write(db_session, tenants)
    _tamper(db_session, 'UPDATE audit_log SET payload = \'{"key": "evil"}\' WHERE seq = 2')
    status = verify_chain(db_session, tenants.a.id)
    assert not status.ok
    assert status.broken_at_seq == 2
    assert status.reason is not None and "altered" in status.reason


def test_altered_actor_breaks_chain(db_session: Session, tenants: TwoTenants) -> None:
    _write(db_session, tenants)
    _tamper(db_session, "UPDATE audit_log SET actor_id = 'someone-else' WHERE seq = 1")
    assert verify_chain(db_session, tenants.a.id).broken_at_seq == 1


def test_rewritten_hash_breaks_next_link(db_session: Session, tenants: TwoTenants) -> None:
    _write(db_session, tenants)
    _tamper(db_session, "UPDATE audit_log SET hash = repeat('f', 64) WHERE seq = 2")
    status = verify_chain(db_session, tenants.a.id)
    assert not status.ok
    assert status.broken_at_seq == 2


def test_deleted_row_breaks_chain(db_session: Session, tenants: TwoTenants) -> None:
    _write(db_session, tenants)
    _tamper(db_session, "DELETE FROM audit_log WHERE seq = 2")
    status = verify_chain(db_session, tenants.a.id)
    assert not status.ok
    assert status.broken_at_seq == 3


# --- DB-level protection ----------------------------------------------------------


def test_trigger_blocks_update_delete_truncate_even_for_owner(
    db_session: Session, tenants: TwoTenants
) -> None:
    _write(db_session, tenants)
    conn = db_session.connection()
    for sql in (
        "UPDATE audit_log SET target = 'x'",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
    ):
        with savepoint(conn), pytest.raises(DBAPIError, match="append-only"):
            conn.exec_driver_sql(sql)
    assert entry_count(db_session, tenants.a.id) == 3


def test_app_role_cannot_update_or_delete(db_session: Session, tenants: TwoTenants) -> None:
    _write(db_session, tenants)
    conn = db_session.connection()
    conn.exec_driver_sql("ALTER TABLE audit_log DISABLE TRIGGER USER")  # isolate the grant check
    conn.exec_driver_sql("SET LOCAL ROLE bastion_app")
    for sql in ("UPDATE audit_log SET target = 'x'", "DELETE FROM audit_log"):
        with savepoint(conn), pytest.raises(ProgrammingError, match="permission denied"):
            conn.exec_driver_sql(sql)


def test_app_role_can_insert_and_read(db_session: Session, tenants: TwoTenants) -> None:
    conn = db_session.connection()
    conn.exec_driver_sql("SET LOCAL ROLE bastion_app")
    record(db_session, tenants.a.id, actor=Actor.system(), event_type=EventType.TENANT_UPDATED)
    rows = db_session.scalars(
        select(AuditEntry), execution_options={TENANT_OPTION: tenants.a.id}
    ).all()
    assert len(rows) == 1
    # And it keeps normal access to ordinary app tables.
    assert conn.exec_driver_sql("SELECT count(*) FROM settings").scalar() is not None


def test_app_role_privileges_on_audit_log(db_session: Session) -> None:
    privileges = db_session.execute(
        text(
            "SELECT privilege_type FROM information_schema.role_table_grants "
            "WHERE grantee = 'bastion_app' AND table_name = 'audit_log'"
        )
    ).scalars()
    assert set(privileges) == {"SELECT", "INSERT"}


# --- payload handling -------------------------------------------------------------


def test_secrets_in_payload_and_target_are_redacted(
    db_session: Session, tenants: TwoTenants
) -> None:
    entry = record(
        db_session,
        tenants.a.id,
        actor=Actor.system(),
        event_type=EventType.SETTINGS_CHANGED,
        target="server enrollment with password=hunter2",
        payload={
            "client_secret": "s3cr3t",
            "headers": {"Authorization": "Bearer abc.def.ghi"},
            "note": "token=xyz987",
            "user": "alice@example.com",
        },
    )
    db_session.expire_all()
    stored = db_session.execute(
        text("SELECT payload::text, target FROM audit_log WHERE id = :id"), {"id": entry.id}
    ).one()
    for leaked in ("s3cr3t", "abc.def.ghi", "xyz987", "hunter2"):
        assert leaked not in stored.payload
        assert leaked not in stored.target
    assert "alice@example.com" in stored.payload
    assert verify_chain(db_session, tenants.a.id).ok


def test_oversized_payload_rejected(db_session: Session, tenants: TwoTenants) -> None:
    with pytest.raises(AuditError, match="exceeds"):
        record(
            db_session,
            tenants.a.id,
            actor=Actor.system(),
            event_type=EventType.SETTINGS_CHANGED,
            payload={"blob": "x" * 70_000},
        )


def test_only_known_event_types(db_session: Session, tenants: TwoTenants) -> None:
    with pytest.raises(TypeError):
        record(
            db_session,
            tenants.a.id,
            actor=Actor.system(),
            event_type="made.up",  # type: ignore[arg-type]
        )
