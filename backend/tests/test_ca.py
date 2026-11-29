import uuid
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.secretbox import SecretBox, generate_key_text, load_secretbox
from app.ingest.ca import CsrError, ensure_ca
from tests.pki import make_csr


@pytest.fixture
def box(tmp_path: Path) -> SecretBox:
    path = tmp_path / "master.key"
    path.write_text(generate_key_text(), encoding="ascii")
    return load_secretbox(path)


def test_ca_created_once_and_reloaded(db_session: Session, box: SecretBox) -> None:
    first = ensure_ca(db_session, box)
    second = ensure_ca(db_session, box)
    assert first.fingerprint_sha256 == second.fingerprint_sha256
    count = db_session.execute(text("SELECT count(*) FROM pki_authorities")).scalar()
    assert count == 1


def test_ca_key_only_stored_encrypted(db_session: Session, box: SecretBox) -> None:
    ensure_ca(db_session, box)
    stored = db_session.execute(text("SELECT key_encrypted FROM pki_authorities")).scalar_one()
    assert "PRIVATE KEY" not in stored
    assert stored.startswith("v1:")


def test_ca_is_a_constrained_ca(db_session: Session, box: SecretBox) -> None:
    ca = ensure_ca(db_session, box)
    bc = ca.cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca is True
    assert bc.path_length == 0


def test_issued_cert_is_bound_to_server_and_verifies(db_session: Session, box: SecretBox) -> None:
    ca = ensure_ca(db_session, box)
    server_id = uuid.uuid4()
    csr_pem, key = make_csr(cn="attacker-chosen-cn")
    issued = ca.issue_client_certificate(csr_pem, server_id=server_id, validity_days=30)
    cert = x509.load_pem_x509_certificate(issued.cert_pem.encode())

    # Signed by the CA (raises if not).
    cert.verify_directly_issued_by(ca.cert)
    # Bastion decides the subject; the CSR's CN is ignored.
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == str(server_id)
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    assert cert.public_key() == key.public_key()
    assert issued.serial_hex == format(cert.serial_number, "x")


def test_rejects_weak_or_unsupported_keys(db_session: Session, box: SecretBox) -> None:
    ca = ensure_ca(db_session, box)
    weak_rsa = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505
    with pytest.raises(CsrError, match="2048"):
        ca.issue_client_certificate(make_csr(weak_rsa)[0], server_id=uuid.uuid4(), validity_days=1)
    odd_curve = ec.generate_private_key(ec.SECP521R1())
    with pytest.raises(CsrError, match="curve"):
        ca.issue_client_certificate(make_csr(odd_curve)[0], server_id=uuid.uuid4(), validity_days=1)


@pytest.mark.parametrize(
    "bad", [b"", b"not a csr", b"-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n", b"x" * 9000]
)
def test_rejects_malformed_csr(db_session: Session, box: SecretBox, bad: bytes) -> None:
    ca = ensure_ca(db_session, box)
    with pytest.raises(CsrError):
        ca.issue_client_certificate(bad, server_id=uuid.uuid4(), validity_days=1)


def test_ca_key_context_is_frozen() -> None:
    # Bound into the stored CA key's encryption: changing it makes existing CAs unreadable
    # (the Bastion rename did exactly that until it was restored).
    from app.ingest.ca import CA_KEY_CONTEXT

    assert CA_KEY_CONTEXT == "kmusoc:pki:server-ca:key:v1"
