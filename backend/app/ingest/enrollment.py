"""Server enrollment: add a server, hand out a one-time install command,
issue its client certificate from a CSR, and revoke it.

Flow
1. An admin adds a server and creates an enrollment token (`create_enrollment`).
   They get a one-line install command containing the single-use token, the
   SHA-256 of the install script and the CA fingerprint.
2. On the server, the script generates a key locally and POSTs only a CSR with
   the token to `/enroll`. `enroll()` consumes the token, signs the CSR and
   returns the client certificate, the CA certificate and the receiver address.
3. `revoke_server()` stops the receiver from accepting the certificate.

Only the SHA-256 of tokens is stored. Tokens are the sole credential the
server presents, so looking one up is the one deliberate cross-tenant query
here (`unscoped=True`); everything after that is scoped to the token's tenant.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import shlex
import unicodedata
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.config import ConfigError, Settings
from app.core.secretbox import SecretBox
from app.core.tenancy import TENANT_OPTION, TenantRepository
from app.ingest.ca import CertificateAuthority, ensure_ca, load_and_check_csr
from app.ingest.storage import health_event
from app.models import EnrollmentToken, Server, ServerStatus
from app.respond.ssh import SshConfigError, key_fingerprint, parse_host_key

INSTALL_SCRIPT = "enroll.sh"
_SERVER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")


class EnrollmentError(RuntimeError):
    """Token missing, unknown, used, expired, or its server is revoked."""


class ServerStateError(RuntimeError):
    pass


class ServerRepository(TenantRepository[Server]):
    model = Server

    def get_by_name(self, name: str) -> Server | None:
        found = self.list(Server.name == name, limit=1)
        return found[0] if found else None


@dataclass(frozen=True)
class EnrollmentOffer:
    token: str  # shown once, never stored
    expires_at: datetime
    command: str


@dataclass(frozen=True)
class EnrollmentResult:
    server: Server
    client_cert_pem: str
    ca_cert_pem: str
    receiver_host: str
    receiver_port: int

    def as_text(self) -> str:
        """Line format the POSIX install script can parse without jq/python."""
        return (
            "BASTION-ENROLL v1\n"
            f"server_id={self.server.id}\n"
            f"receiver_host={self.receiver_host}\n"
            f"receiver_port={self.receiver_port}\n"
            f"{self.client_cert_pem.strip()}\n"
            f"{self.ca_cert_pem.strip()}\n"
        )


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def clean_reported(value: str | None, max_len: int = 255) -> str | None:
    """Server-reported text is untrusted: drop control chars and cap length."""
    if not value:
        return None
    cleaned = "".join(ch for ch in value if unicodedata.category(ch)[0] != "C").strip()
    return cleaned[:max_len] or None


def install_script_path(settings: Settings) -> Path:
    return Path(settings.server_kit_dir) / INSTALL_SCRIPT


def install_script_sha256(settings: Settings) -> str:
    return hashlib.sha256(install_script_path(settings).read_bytes()).hexdigest()


def build_install_command(
    settings: Settings, *, token: str, ca_fingerprint: str, script_sha256: str
) -> str:
    if not settings.public_url:
        raise ConfigError("PUBLIC_URL must be set to create install commands")
    base = settings.public_url.rstrip("/")
    url = shlex.quote(f"{base}/enroll/install.sh")
    args = " ".join(
        shlex.quote(a) for a in ("--url", base, "--token", token, "--ca-sha256", ca_fingerprint)
    )
    # mktemp avoids a predictable /tmp path; the SHA-256 check pins the script
    # the admin saw in the UI before anything runs as root.
    return (
        f'f=$(mktemp) && curl -fsSo "$f" {url} '
        f'&& echo "{script_sha256}  $f" | sha256sum -c --quiet '
        f'&& sudo sh "$f" {args}'
    )


# --- admin operations (called from the CLI now, the API after WP-21) -----------


def add_server(
    session: Session,
    tenant_id: uuid.UUID,
    *,
    name: str,
    actor: Actor,
    silence_threshold_s: int = 900,
) -> Server:
    if not _SERVER_NAME_RE.fullmatch(name):
        raise ValueError("Server name: 1-100 chars, letters, digits, '.', '_' or '-'")
    if not 60 <= silence_threshold_s <= 7 * 86400:
        raise ValueError("silence_threshold_s must be between 60 s and 7 days")
    repo = ServerRepository(session, tenant_id)
    if repo.get_by_name(name) is not None:
        raise ValueError(f"A server named {name!r} already exists")
    server = repo.add(Server(name=name, silence_threshold_s=silence_threshold_s))
    record(
        session,
        tenant_id,
        actor=actor,
        event_type=EventType.SERVER_CREATED,
        target=f"server:{server.id}",
        payload={"name": name, "silence_threshold_s": silence_threshold_s},
    )
    return server


def create_enrollment(
    session: Session,
    settings: Settings,
    box: SecretBox,
    tenant_id: uuid.UUID,
    server_id: uuid.UUID,
    *,
    actor: Actor,
    ttl_s: int | None = None,
) -> EnrollmentOffer:
    """New single-use token for a pending or active (re-enroll) server."""
    server = ServerRepository(session, tenant_id).get(server_id)
    if server is None:
        raise LookupError("server not found")
    if server.status == ServerStatus.REVOKED:
        raise ServerStateError("revoked servers can't be re-enrolled; add a new server")
    ttl = ttl_s or settings.enrollment_token_ttl_s
    if not 60 <= ttl <= 86400:
        raise ValueError("ttl_s must be between 60 and 86400 seconds")

    ca = ensure_ca(session, box)
    script_sha = install_script_sha256(settings)

    # Only one live token per server: drop older unused ones.
    session.execute(
        delete(EnrollmentToken).where(
            EnrollmentToken.server_id == server.id, EnrollmentToken.used_at.is_(None)
        ),
        execution_options={TENANT_OPTION: tenant_id},
    )
    token = secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=ttl)
    session.add(
        EnrollmentToken(
            tenant_id=tenant_id,
            server_id=server.id,
            token_sha256=_hash_token(token),
            created_at=now,
            expires_at=expires_at,
        )
    )
    session.flush()
    record(
        session,
        tenant_id,
        actor=actor,
        event_type=EventType.SERVER_ENROLLMENT_ISSUED,
        target=f"server:{server.id}",
        payload={"expires_at": expires_at.isoformat(), "ttl_s": ttl},
    )
    command = build_install_command(
        settings, token=token, ca_fingerprint=ca.fingerprint_sha256, script_sha256=script_sha
    )
    return EnrollmentOffer(token=token, expires_at=expires_at, command=command)


def revoke_server(
    session: Session, tenant_id: uuid.UUID, server_id: uuid.UUID, *, actor: Actor, reason: str
) -> Server:
    server = ServerRepository(session, tenant_id).get(server_id)
    if server is None:
        raise LookupError("server not found")
    if server.status == ServerStatus.REVOKED:
        return server
    server.status = ServerStatus.REVOKED
    server.revoked_at = datetime.now(UTC)
    session.execute(
        delete(EnrollmentToken).where(
            EnrollmentToken.server_id == server.id, EnrollmentToken.used_at.is_(None)
        ),
        execution_options={TENANT_OPTION: tenant_id},
    )
    session.flush()
    record(
        session,
        tenant_id,
        actor=actor,
        event_type=EventType.SERVER_REVOKED,
        target=f"server:{server.id}",
        payload={"reason": clean_reported(reason, 500), "cert_serial": server.cert_serial},
    )
    return server


# --- the server's side: redeem a token ---------------------------------------


def _consume_token(session: Session, token: str) -> EnrollmentToken:
    if not token or len(token) > 200:
        raise EnrollmentError("invalid token")
    row = session.scalars(
        select(EnrollmentToken)
        .where(EnrollmentToken.token_sha256 == _hash_token(token))
        .with_for_update(),
        # Deliberate cross-tenant lookup: the token is the only credential.
        execution_options={"unscoped": True},
    ).one_or_none()
    now = datetime.now(UTC)
    if row is None or row.used_at is not None or row.expires_at <= now:
        raise EnrollmentError("invalid token")
    row.used_at = now
    session.flush()
    return row


def enroll(
    session: Session,
    settings: Settings,
    box: SecretBox,
    *,
    token: str,
    csr_pem: bytes,
    reported_hostname: str | None,
    reported_os: str | None,
    ssh_host_key: str | None = None,
) -> EnrollmentResult:
    if not settings.receiver_host:
        raise ConfigError("RECEIVER_HOST must be set to enroll servers")
    # Validate the CSR before spending the token, so a bad request never burns it.
    load_and_check_csr(csr_pem)
    token_row = _consume_token(session, token)
    tenant_id = token_row.tenant_id
    server = ServerRepository(session, tenant_id).get(token_row.server_id)
    if server is None or server.status == ServerStatus.REVOKED:
        raise EnrollmentError("invalid token")

    ca: CertificateAuthority = ensure_ca(session, box)
    issued = ca.issue_client_certificate(
        csr_pem, server_id=server.id, validity_days=settings.server_cert_validity_days
    )
    previous_serial = server.cert_serial
    server.status = ServerStatus.ACTIVE
    server.cert_serial = issued.serial_hex
    server.cert_fingerprint_sha256 = issued.fingerprint_sha256
    server.cert_not_after = issued.not_after
    server.enrolled_at = datetime.now(UTC)
    server.reported_hostname = clean_reported(reported_hostname)
    server.reported_os = clean_reported(reported_os)
    # The SSH host key arrives with the single-use token, so it is pinned (WP-19).
    # A malformed one is ignored (logged in the audit entry), never a reason to fail.
    host_key_note: str | None = None
    if ssh_host_key:
        try:
            server.ssh_host_key = parse_host_key(ssh_host_key[:4000])
            host_key_note = key_fingerprint(server.ssh_host_key)
        except SshConfigError as exc:
            host_key_note = f"rejected: {exc}"
    session.flush()
    record(
        session,
        tenant_id,
        actor=Actor.system("enrollment"),
        event_type=EventType.SERVER_ENROLLED,
        target=f"server:{server.id}",
        payload={
            "cert_serial": issued.serial_hex,
            "cert_fingerprint_sha256": issued.fingerprint_sha256,
            "cert_not_after": issued.not_after.isoformat(),
            "replaced_serial": previous_serial,
            "reported_hostname": server.reported_hostname,
            "reported_os": server.reported_os,
            "ssh_host_key": host_key_note,
        },
    )
    # A Bastion event R10 reads: enroll.sh restarts rsyslog right after this, and the
    # "rsyslog stopped" lines that follow are expected (F3). Our clock, not log content.
    health_event(
        session, server.id, tenant_id, "server_enrolled", server.enrolled_at,
        {"cert_serial": issued.serial_hex},
    )  # fmt: skip
    return EnrollmentResult(
        server=server,
        client_cert_pem=issued.cert_pem,
        ca_cert_pem=ca.cert_pem,
        receiver_host=settings.receiver_host,
        receiver_port=settings.receiver_port,
    )


def find_active_server_by_serial(session: Session, serial_hex: str) -> Server | None:
    """For the receiver (WP-06): which server, if any, owns this certificate?

    A certificate is accepted only if it is the *current* certificate of an
    active (or silent) server. Old certificates (replaced by re-enrollment)
    and revoked servers match nothing.
    """
    server = session.scalars(
        select(Server).where(Server.cert_serial == serial_hex.lower()),
        # Deliberate cross-tenant lookup: the certificate decides the tenant.
        execution_options={"unscoped": True},
    ).one_or_none()
    if server is None or server.status not in (ServerStatus.ACTIVE, ServerStatus.SILENT):
        return None
    return server
