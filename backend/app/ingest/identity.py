"""Map a verified client certificate to (tenant, server).

The TLS layer has already checked that the certificate chains to our CA. Here
we decide whether it belongs to a server that is currently allowed to send:
its serial must be the *current* serial of an active (or silent) server, and
its CN must be that server's id. Anything else (revoked server, replaced
certificate, unknown serial) is rejected.

Results are cached briefly so a reconnect storm doesn't hit the database, and
so a revocation takes effect within `ttl_s` seconds.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass
from typing import Protocol

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy.orm import Session, sessionmaker

from app.ingest.ca import serial_hex
from app.ingest.enrollment import find_active_server_by_serial


@dataclass(frozen=True)
class ServerIdentity:
    tenant_id: uuid.UUID
    server_id: uuid.UUID
    serial_hex: str


class IdentityRejectedError(Exception):
    def __init__(self, kind: str, detail: str) -> None:
        super().__init__(detail)
        self.kind = kind  # "bad_client_cert" or "unknown_or_revoked"


class IdentityResolver(Protocol):
    async def resolve(self, serial: str) -> ServerIdentity | None: ...


def identity_from_der(der: bytes) -> tuple[str, str]:
    """Return (serial_hex, CN) after checking the cert is a Bastion client cert."""
    try:
        cert = x509.load_der_x509_certificate(der)
        cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except (ValueError, x509.ExtensionNotFound):
        raise IdentityRejectedError(
            "bad_client_cert", "certificate lacks required fields"
        ) from None
    if ExtendedKeyUsageOID.CLIENT_AUTH not in eku or len(cns) != 1:
        raise IdentityRejectedError("bad_client_cert", "not a Bastion client certificate")
    cn = cns[0].value
    return serial_hex(cert.serial_number), cn if isinstance(cn, str) else cn.decode()


async def check_identity(der: bytes | None, resolver: IdentityResolver) -> ServerIdentity:
    if not der:
        raise IdentityRejectedError("bad_client_cert", "no client certificate")
    serial, cn = identity_from_der(der)
    identity = await resolver.resolve(serial)
    if identity is None:
        raise IdentityRejectedError("unknown_or_revoked", f"certificate serial {serial} not active")
    if cn != str(identity.server_id):
        raise IdentityRejectedError("bad_client_cert", "certificate CN does not match its server")
    return identity


class StaticResolver:
    """Fixed serial -> identity map. For tests and offline replay."""

    def __init__(self, identities: dict[str, ServerIdentity] | None = None) -> None:
        self.identities = dict(identities or {})

    async def resolve(self, serial: str) -> ServerIdentity | None:
        return self.identities.get(serial)


class DbResolver:
    """Looks serials up in `servers`, with a short positive/negative cache."""

    def __init__(self, session_factory: sessionmaker[Session], ttl_s: float = 30.0) -> None:
        self._factory = session_factory
        self._ttl = ttl_s
        self._cache: dict[str, tuple[float, ServerIdentity | None]] = {}
        self._max_entries = 100_000

    def _lookup(self, serial: str) -> ServerIdentity | None:
        with self._factory() as session:
            server = find_active_server_by_serial(session, serial)
            if server is None:
                return None
            return ServerIdentity(server.tenant_id, server.id, serial)

    async def resolve(self, serial: str) -> ServerIdentity | None:
        now = time.monotonic()
        hit = self._cache.get(serial)
        if hit is not None and now - hit[0] < self._ttl:
            return hit[1]
        identity = await asyncio.to_thread(self._lookup, serial)
        if len(self._cache) >= self._max_entries:
            self._cache.clear()
        self._cache[serial] = (now, identity)
        return identity
