"""Admin CLI: retention setting (WP-08)."""

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import cli
from app.core.config import Settings
from app.core.tenancy import TENANT_OPTION
from app.models import AuditEntry
from tests.conftest import TwoTenants


def test_retention_show_set_and_audit(
    db_session: Session, tenants: TwoTenants, settings: Settings
) -> None:
    slug = tenants.a.slug
    assert cli.run(["tenant", "retention", "--tenant", slug], settings, db_session).endswith(
        "kept 90 days"
    )
    out = cli.run(["tenant", "retention", "--tenant", slug, "--days", "30"], settings, db_session)
    assert out.endswith("kept 30 days (was 90)")
    assert "kept 30 days" in cli.run(
        ["tenant", "retention", "--tenant", slug], settings, db_session
    )
    # The other tenant is unaffected.
    assert "kept 90 days" in cli.run(
        ["tenant", "retention", "--tenant", tenants.b.slug], settings, db_session
    )
    [entry] = db_session.scalars(
        select(AuditEntry).where(AuditEntry.event_type == "settings.changed"),
        execution_options={TENANT_OPTION: tenants.a.id},
    ).all()
    assert entry.payload == {"key": "retention_days", "old": 90, "new": 30}


@pytest.mark.parametrize("days", ["0", "3651", "-5"])
def test_retention_rejects_out_of_range(
    db_session: Session, tenants: TwoTenants, settings: Settings, days: str
) -> None:
    with pytest.raises(cli.CliError):
        cli.run(
            ["tenant", "retention", "--tenant", tenants.a.slug, "--days", days],
            settings,
            db_session,
        )


def test_recent_events_are_scoped_and_printable(
    db_session: Session, tenants: TwoTenants, settings: Settings
) -> None:
    from app.ingest.normalize import normalize_pending
    from tests.test_normalize import LATER, _ingest, _line
    from tests.test_storage import _active_server

    a = _active_server(db_session, tenants.a.id)
    b = _active_server(db_session, tenants.b.id, "db1")
    _ingest(db_session, a, [_line("sshd", "Invalid user \x1b[31mevil from 203.0.113.9 port 22")])
    _ingest(db_session, b, [_line("sshd", "Failed password for bob from 203.0.113.7 port 1 ssh2")])
    normalize_pending(db_session, LATER)
    out = cli.run(["ingest", "events", "--tenant", tenants.a.slug], settings, db_session)
    assert "ssh_invalid_user" in out and "web1" in out
    assert "\x1b" not in out and "bob" not in out and "db1" not in out
