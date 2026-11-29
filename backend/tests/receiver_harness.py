"""In-process receiver + client certificates for tests (no database needed)."""

from __future__ import annotations

import asyncio
import ssl
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from app.ingest.ca import CertificateAuthority, _new_ca
from app.ingest.identity import ServerIdentity, StaticResolver
from app.ingest.receiver import (
    ReceiverConfig,
    SyslogReceiver,
    build_server_context,
    issue_receiver_identity,
)
from app.ingest.replay import client_context
from app.ingest.sink import MemorySink
from tests.pki import make_csr


def new_ca() -> CertificateAuthority:
    cert, key = _new_ca()
    return CertificateAuthority(cert, key)


@dataclass
class Client:
    identity: ServerIdentity
    cert_file: str
    key_file: str


def make_client(
    ca: CertificateAuthority, tmp: Path, *, cn_server_id: uuid.UUID | None = None
) -> Client:
    server_id = uuid.uuid4()
    csr, key = make_csr()
    issued = ca.issue_client_certificate(csr, server_id=cn_server_id or server_id, validity_days=1)
    cert_file = tmp / f"{server_id}.pem"
    key_file = tmp / f"{server_id}.key"
    cert_file.write_text(issued.cert_pem, encoding="ascii")
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    serial = format(x509.load_pem_x509_certificate(issued.cert_pem.encode()).serial_number, "x")
    return Client(ServerIdentity(uuid.uuid4(), server_id, serial), str(cert_file), str(key_file))


@dataclass
class Harness:
    ca: CertificateAuthority
    receiver: SyslogReceiver
    resolver: StaticResolver
    sink: MemorySink
    tmp: Path

    def client(self, *, register: bool = True) -> Client:
        c = make_client(self.ca, self.tmp)
        if register:
            self.resolver.identities[c.identity.serial_hex] = c.identity
        return c

    def ctx(self, client: Client | None) -> ssl.SSLContext:
        if client is None:
            return client_context(self.ca.cert_pem)
        return client_context(self.ca.cert_pem, client.cert_file, client.key_file)

    async def connect(
        self, client: Client | None
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await asyncio.open_connection(
            "127.0.0.1", self.receiver.port, ssl=self.ctx(client), server_hostname="localhost"
        )


TEST_CONFIG = ReceiverConfig(
    host="127.0.0.1",
    port=0,
    max_message_bytes=1024,
    hard_max_frame_bytes=8192,
    handshake_timeout_s=2,
    frame_timeout_s=2,
    idle_timeout_s=5,
    identity_recheck_s=0.2,
)


@asynccontextmanager
async def running_receiver(
    tmp: Path, *, sink: MemorySink | None = None, **overrides: object
) -> AsyncIterator[Harness]:
    ca = new_ca()
    cert_pem, key_pem = issue_receiver_identity(ca, ["localhost"])
    ctx = build_server_context(ca.cert_pem, cert_pem, key_pem)
    resolver = StaticResolver()
    sink = sink or MemorySink()
    config = replace(TEST_CONFIG, **overrides)  # type: ignore[arg-type]
    receiver = SyslogReceiver(config, ctx, resolver, sink)
    await receiver.start()
    try:
        yield Harness(ca, receiver, resolver, sink, tmp)
    finally:
        await receiver.close()


async def wait_for(predicate: object, timeout: float = 3.0) -> bool:
    assert callable(predicate)
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while loop.time() < end:
        if predicate():
            return True
        await asyncio.sleep(0.01)
    return bool(predicate())
