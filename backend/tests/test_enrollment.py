"""Enrollment service: tokens, certificates, revocation, tenant binding, audit."""

import shlex
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from app.audit import Actor, verify_chain
from app.core.config import Settings
from app.core.keys import get_secretbox
from app.core.secretbox import SecretBox
from app.core.tenancy import TENANT_OPTION
from app.ingest.enrollment import (
    EnrollmentError,
    ServerStateError,
    add_server,
    create_enrollment,
    enroll,
    find_active_server_by_serial,
    install_script_sha256,
    revoke_server,
)
from app.models import AuditEntry, EnrollmentToken, Server, ServerStatus
from tests.conftest import TwoTenants
from tests.pki import enrollment_settings, make_csr

ADMIN = Actor.system("test-admin")


@pytest.fixture
def cfg(tmp_path: Path, db_url: str) -> Settings:
    return enrollment_settings(tmp_path, db_url)


@pytest.fixture
def box(cfg: Settings) -> SecretBox:
    return get_secretbox(cfg)


def _server(session: Session, tenants: TwoTenants, name: str = "web1") -> Server:
    return add_server(session, tenants.a.id, name=name, actor=ADMIN)


def _enroll(session: Session, cfg: Settings, box: SecretBox, token: str) -> x509.Certificate:
    result = enroll(
        session,
        cfg,
        box,
        token=token,
        csr_pem=make_csr()[0],
        reported_hostname="web1.alpha.example",
        reported_os="Debian GNU/Linux 12 (bookworm)",
    )
    return x509.load_pem_x509_certificate(result.client_cert_pem.encode())


def test_full_enrollment(
    db_session: Session, tenants: TwoTenants, cfg: Settings, box: SecretBox
) -> None:
    server = _server(db_session, tenants)
    assert server.status == ServerStatus.PENDING
    offer = create_enrollment(db_session, cfg, box, tenants.a.id, server.id, actor=ADMIN)

    result = enroll(
        db_session,
        cfg,
        box,
        token=offer.token,
        csr_pem=make_csr()[0],
        reported_hostname="web1\x1b[31m.alpha",  # control chars from an untrusted server
        reported_os="Ubuntu 24.04 LTS",
    )
    assert result.server.status == ServerStatus.ACTIVE
    assert result.server.reported_hostname == "web1[31m.alpha"
    assert result.receiver_host == "logs.soc.example.test"
    cert = x509.load_pem_x509_certificate(result.client_cert_pem.encode())
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == str(server.id)
    assert result.server.cert_serial == format(cert.serial_number, "x")

    text_out = result.as_text()
    assert text_out.startswith("BASTION-ENROLL v1\n")
    assert text_out.count("BEGIN CERTIFICATE") == 2


def test_token_is_single_use(
    db_session: Session, tenants: TwoTenants, cfg: Settings, box: SecretBox
) -> None:
    server = _server(db_session, tenants)
    offer = create_enrollment(db_session, cfg, box, tenants.a.id, server.id, actor=ADMIN)
    _enroll(db_session, cfg, box, offer.token)
    with pytest.raises(EnrollmentError):
        _enroll(db_session, cfg, box, offer.token)


def test_expired_token_rejected(
    db_session: Session, tenants: TwoTenants, cfg: Settings, box: SecretBox
) -> None:
    server = _server(db_session, tenants)
    offer = create_enrollment(db_session, cfg, box, tenants.a.id, server.id, actor=ADMIN)
    db_session.execute(
        update(EnrollmentToken).values(expires_at=datetime.now(UTC) - timedelta(seconds=1)),
        execution_options={TENANT_OPTION: tenants.a.id},
    )
    with pytest.raises(EnrollmentError):
        _enroll(db_session, cfg, box, offer.token)


@pytest.mark.parametrize("token", ["", "x" * 500, "not-a-real-token-0123456789"])
def test_unknown_tokens_rejected(
    db_session: Session, cfg: Settings, box: SecretBox, token: str
) -> None:
    with pytest.raises(EnrollmentError):
        _enroll(db_session, cfg, box, token)


def test_new_token_replaces_unused_one(
    db_session: Session, tenants: TwoTenants, cfg: Settings, box: SecretBox
) -> None:
    server = _server(db_session, tenants)
    old = create_enrollment(db_session, cfg, box, tenants.a.id, server.id, actor=ADMIN)
    new = create_enrollment(db_session, cfg, box, tenants.a.id, server.id, actor=ADMIN)
    with pytest.raises(EnrollmentError):
        _enroll(db_session, cfg, box, old.token)
    _enroll(db_session, cfg, box, new.token)


def test_tokens_stored_only_as_hash(
    db_session: Session, tenants: TwoTenants, cfg: Settings, box: SecretBox
) -> None:
    server = _server(db_session, tenants)
    offer = create_enrollment(db_session, cfg, box, tenants.a.id, server.id, actor=ADMIN)
    dump = db_session.execute(
        text("SELECT string_agg(t::text, '') FROM enrollment_tokens t")
    ).scalar_one()
    audit = db_session.execute(text("SELECT string_agg(a::text, '') FROM audit_log a")).scalar_one()
    assert offer.token not in dump
    assert offer.token not in audit


def test_reenroll_replaces_certificate(
    db_session: Session, tenants: TwoTenants, cfg: Settings, box: SecretBox
) -> None:
    server = _server(db_session, tenants)
    first = _enroll(
        db_session,
        cfg,
        box,
        create_enrollment(db_session, cfg, box, tenants.a.id, server.id, actor=ADMIN).token,
    )
    second = _enroll(
        db_session,
        cfg,
        box,
        create_enrollment(db_session, cfg, box, tenants.a.id, server.id, actor=ADMIN).token,
    )
    assert find_active_server_by_serial(db_session, format(first.serial_number, "x")) is None
    found = find_active_server_by_serial(db_session, format(second.serial_number, "x"))
    assert found is not None and found.id == server.id


def test_revoke_blocks_certificate_and_tokens(
    db_session: Session, tenants: TwoTenants, cfg: Settings, box: SecretBox
) -> None:
    server = _server(db_session, tenants)
    cert = _enroll(
        db_session,
        cfg,
        box,
        create_enrollment(db_session, cfg, box, tenants.a.id, server.id, actor=ADMIN).token,
    )
    pending = create_enrollment(db_session, cfg, box, tenants.a.id, server.id, actor=ADMIN)
    revoke_server(db_session, tenants.a.id, server.id, actor=ADMIN, reason="decommissioned")

    assert find_active_server_by_serial(db_session, format(cert.serial_number, "x")) is None
    with pytest.raises(EnrollmentError):
        _enroll(db_session, cfg, box, pending.token)
    with pytest.raises(ServerStateError):
        create_enrollment(db_session, cfg, box, tenants.a.id, server.id, actor=ADMIN)


def test_certificate_maps_to_its_own_tenant_only(
    db_session: Session, tenants: TwoTenants, cfg: Settings, box: SecretBox
) -> None:
    a_server = add_server(db_session, tenants.a.id, name="shared-name", actor=ADMIN)
    b_server = add_server(db_session, tenants.b.id, name="shared-name", actor=ADMIN)
    a_cert = _enroll(
        db_session,
        cfg,
        box,
        create_enrollment(db_session, cfg, box, tenants.a.id, a_server.id, actor=ADMIN).token,
    )
    found = find_active_server_by_serial(db_session, format(a_cert.serial_number, "x"))
    assert found is not None
    assert found.tenant_id == tenants.a.id
    assert found.id != b_server.id


def test_tenant_b_cannot_issue_tokens_for_tenant_a_server(
    db_session: Session, tenants: TwoTenants, cfg: Settings, box: SecretBox
) -> None:
    a_server = _server(db_session, tenants)
    with pytest.raises(LookupError):
        create_enrollment(db_session, cfg, box, tenants.b.id, a_server.id, actor=ADMIN)
    with pytest.raises(LookupError):
        revoke_server(db_session, tenants.b.id, a_server.id, actor=ADMIN, reason="x")


def test_lifecycle_is_audited(
    db_session: Session, tenants: TwoTenants, cfg: Settings, box: SecretBox
) -> None:
    server = _server(db_session, tenants)
    _enroll(
        db_session,
        cfg,
        box,
        create_enrollment(db_session, cfg, box, tenants.a.id, server.id, actor=ADMIN).token,
    )
    revoke_server(db_session, tenants.a.id, server.id, actor=ADMIN, reason="test")
    events = db_session.scalars(
        select(AuditEntry.event_type).order_by(AuditEntry.seq),
        execution_options={TENANT_OPTION: tenants.a.id},
    ).all()
    assert events == [
        "server.created",
        "server.enrollment_issued",
        "server.enrolled",
        "server.revoked",
    ]
    assert verify_chain(db_session, tenants.a.id).ok


def test_install_command_pins_script_and_ca(
    db_session: Session, tenants: TwoTenants, cfg: Settings, box: SecretBox
) -> None:
    server = _server(db_session, tenants)
    offer = create_enrollment(db_session, cfg, box, tenants.a.id, server.id, actor=ADMIN)
    assert install_script_sha256(cfg) in offer.command
    assert "mktemp" in offer.command
    assert "sha256sum -c" in offer.command
    parts = shlex.split(offer.command.split("sudo sh")[1])
    assert parts[parts.index("--token") + 1] == offer.token
    assert parts[parts.index("--url") + 1] == "https://soc.example.test/api"


@pytest.mark.parametrize("name", ["", "has space", "x" * 101, "../etc", "-leading-dash"])
def test_server_name_validated(db_session: Session, tenants: TwoTenants, name: str) -> None:
    with pytest.raises(ValueError):
        add_server(db_session, tenants.a.id, name=name, actor=ADMIN)


def test_enrollment_pins_the_reported_ssh_host_key(
    db_session: Session, tenants: TwoTenants, cfg: Settings, box: SecretBox
) -> None:
    host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICzhk8IwH0J16oEmRp+6nhVfxxyta2DnZJvwX+2/6Zpo"
    server = _server(db_session, tenants)
    offer = create_enrollment(db_session, cfg, box, tenants.a.id, server.id, actor=ADMIN)
    result = enroll(db_session, cfg, box, token=offer.token, csr_pem=make_csr()[0],
                    reported_hostname="web1", reported_os="Debian 12",
                    ssh_host_key=host_key + " root@web1")  # fmt: skip
    assert result.server.ssh_host_key == host_key
    # A malformed key never fails enrollment and never replaces a pinned key.
    other = _server(db_session, tenants, "web2")
    offer = create_enrollment(db_session, cfg, box, tenants.a.id, other.id, actor=ADMIN)
    result = enroll(db_session, cfg, box, token=offer.token, csr_pem=make_csr()[0],
                    reported_hostname="web2", reported_os="Debian 12",
                    ssh_host_key="ssh-ed25519 $(id)")  # fmt: skip
    assert result.server.ssh_host_key is None
    entry = db_session.scalars(
        select(AuditEntry)
        .where(AuditEntry.target == f"server:{other.id}")
        .order_by(AuditEntry.seq.desc()),
        execution_options={TENANT_OPTION: tenants.a.id},
    ).first()
    assert entry is not None and entry.payload["ssh_host_key"].startswith("rejected")
