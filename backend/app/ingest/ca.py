"""Internal certificate authority for server identity (mTLS).

One CA per Bastion install signs a client certificate for every enrolled
server. Servers generate their own key pair and send only a CSR, so server
private keys never leave the server.

The CSR's subject and extensions are ignored: Bastion decides what goes into
the certificate (CN = server id). Which tenant a certificate belongs to is
decided by looking up its serial in the `servers` table, never by anything the
certificate or the log stream claims.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.secretbox import SecretBox
from app.models import PkiAuthority

CA_NAME = "server-ca"
# Storage format id, bound into the encryption: it keeps its original value so
# existing CA keys stay readable. Not a product name; never rename it.
CA_KEY_CONTEXT = "kmusoc:pki:server-ca:key:v1"
CA_VALIDITY_DAYS = 3650
MAX_CSR_BYTES = 8 * 1024
_CLOCK_SKEW = timedelta(minutes=5)
_CA_LOCK_KEY = 0x4B4D5553_4F43_4341  # arbitrary advisory-lock id ("KMUSOCCA", the old name)


class CsrError(ValueError):
    """The certificate signing request is invalid or uses a weak key."""


@dataclass(frozen=True)
class IssuedCertificate:
    cert_pem: str
    serial_hex: str
    fingerprint_sha256: str
    not_after: datetime


def fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def serial_hex(serial: int) -> str:
    return format(serial, "x")


class CertificateAuthority:
    def __init__(self, cert: x509.Certificate, key: ec.EllipticCurvePrivateKey) -> None:
        self.cert = cert
        self._key = key

    def __repr__(self) -> str:
        return f"CertificateAuthority(subject={self.cert.subject.rfc4514_string()!r})"

    @property
    def cert_pem(self) -> str:
        return self.cert.public_bytes(serialization.Encoding.PEM).decode()

    @property
    def fingerprint_sha256(self) -> str:
        return fingerprint(self.cert)

    def issue_client_certificate(
        self, csr_pem: bytes, *, server_id: uuid.UUID, validity_days: int
    ) -> IssuedCertificate:
        csr = load_and_check_csr(csr_pem)
        now = datetime.now(UTC)
        not_after = now + timedelta(days=validity_days)
        builder = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name(
                    [
                        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Bastion"),
                        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "servers"),
                        x509.NameAttribute(NameOID.COMMON_NAME, str(server_id)),
                    ]
                )
            )
            .issuer_name(self.cert.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _CLOCK_SKEW)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(
                x509.SubjectAlternativeName(
                    [x509.UniformResourceIdentifier(f"urn:bastion:server:{server_id}")]
                ),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()),
                critical=False,
            )
        )
        cert = builder.sign(self._key, hashes.SHA256())
        return IssuedCertificate(
            cert_pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
            serial_hex=serial_hex(cert.serial_number),
            fingerprint_sha256=fingerprint(cert),
            not_after=not_after,
        )

    def issue_server_certificate(
        self,
        public_key: ec.EllipticCurvePublicKey,
        *,
        dns_names: list[str],
        validity_days: int,
    ) -> IssuedCertificate:
        """TLS server certificate for the syslog receiver (serverAuth, SAN = dns_names)."""
        if not dns_names:
            raise ValueError("at least one DNS name is required")
        now = datetime.now(UTC)
        not_after = now + timedelta(days=validity_days)
        cert = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name(
                    [
                        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Bastion"),
                        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "receiver"),
                        x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0]),
                    ]
                )
            )
            .issuer_name(self.cert.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _CLOCK_SKEW)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(n) for n in dns_names]), critical=False
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()),
                critical=False,
            )
            .sign(self._key, hashes.SHA256())
        )
        return IssuedCertificate(
            cert_pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
            serial_hex=serial_hex(cert.serial_number),
            fingerprint_sha256=fingerprint(cert),
            not_after=not_after,
        )


def load_and_check_csr(csr_pem: bytes) -> x509.CertificateSigningRequest:
    if len(csr_pem) > MAX_CSR_BYTES:
        raise CsrError("CSR too large")
    try:
        csr = x509.load_pem_x509_csr(csr_pem)
    except ValueError:
        raise CsrError("CSR is not a valid PEM certificate request") from None
    if not csr.is_signature_valid:
        raise CsrError("CSR signature is invalid")
    key = csr.public_key()
    if isinstance(key, ec.EllipticCurvePublicKey):
        if key.curve.name not in {"secp256r1", "secp384r1"}:
            raise CsrError(f"EC curve {key.curve.name} not allowed (use P-256 or P-384)")
    elif isinstance(key, rsa.RSAPublicKey):
        if key.key_size < 2048:
            raise CsrError("RSA keys must be at least 2048 bits")
    else:
        raise CsrError("Only EC (P-256/P-384) and RSA (>= 2048) keys are allowed")
    return csr


def _new_ca() -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Bastion"),
            x509.NameAttribute(NameOID.COMMON_NAME, f"Bastion {CA_NAME} {uuid.uuid4().hex[:8]}"),
        ]
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _CLOCK_SKEW)
        .not_valid_after(now + timedelta(days=CA_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert, key


def _load(row: PkiAuthority, box: SecretBox) -> CertificateAuthority:
    cert = x509.load_pem_x509_certificate(row.cert_pem.encode())
    key_pem = box.decrypt(row.key_encrypted, context=CA_KEY_CONTEXT)
    key = serialization.load_pem_private_key(key_pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise RuntimeError("CA key has an unexpected type")
    return CertificateAuthority(cert, key)


def ensure_ca(session: Session, box: SecretBox) -> CertificateAuthority:
    """Load the CA, creating it on first use (safe under concurrency)."""
    session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _CA_LOCK_KEY})
    row = session.scalars(select(PkiAuthority).where(PkiAuthority.name == CA_NAME)).one_or_none()
    if row is not None:
        return _load(row, box)

    cert, key = _new_ca()
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    row = PkiAuthority(
        name=CA_NAME,
        cert_pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
        key_encrypted=box.encrypt(key_pem, context=CA_KEY_CONTEXT),
        fingerprint_sha256=fingerprint(cert),
        not_after=cert.not_valid_after_utc,
    )
    session.add(row)
    session.flush()
    return CertificateAuthority(cert, key)
