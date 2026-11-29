"""Test helpers for keys, CSRs and enrollment settings."""

from __future__ import annotations

from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from app.core.config import Settings
from app.core.secretbox import generate_key_text

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVER_KIT = REPO_ROOT / "server-kit"


def make_csr(
    key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey | None = None,
    cn: str = "bastion-enroll",
) -> tuple[bytes, ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey]:
    key = key or ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM), key


def enrollment_settings(tmp_path: Path, database_url: str) -> Settings:
    key_file = tmp_path / "master.key"
    key_file.write_text(generate_key_text(), encoding="ascii")
    return Settings(
        app_env="test",
        database_url=database_url,  # type: ignore[arg-type]
        master_key_file=str(key_file),
        public_url="https://soc.example.test/api",
        receiver_host="logs.soc.example.test",
        server_kit_dir=str(SERVER_KIT),
    )
