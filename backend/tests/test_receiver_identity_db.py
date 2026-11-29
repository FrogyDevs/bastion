"""DbResolver against the real schema: only the current cert of an active server maps."""

import asyncio
import contextlib
from collections.abc import Iterator
from pathlib import Path
from typing import cast

from cryptography import x509
from sqlalchemy.orm import Session, sessionmaker

from app.audit import Actor
from app.core.config import Settings
from app.core.keys import get_secretbox
from app.ingest.enrollment import add_server, create_enrollment, enroll, revoke_server
from app.ingest.identity import DbResolver
from tests.conftest import TwoTenants
from tests.pki import enrollment_settings, make_csr

ADMIN = Actor.system("test")


def _factory(session: Session) -> sessionmaker[Session]:
    @contextlib.contextmanager
    def make() -> Iterator[Session]:
        yield session  # the test's transaction; not closed here

    return cast(sessionmaker[Session], make)


def _enroll(session: Session, cfg: Settings, tenant_id: object, server_id: object) -> str:
    box = get_secretbox(cfg)
    offer = create_enrollment(session, cfg, box, tenant_id, server_id, actor=ADMIN)  # type: ignore[arg-type]
    result = enroll(
        session,
        cfg,
        box,
        token=offer.token,
        csr_pem=make_csr()[0],
        reported_hostname=None,
        reported_os=None,
    )
    cert = x509.load_pem_x509_certificate(result.client_cert_pem.encode())
    return format(cert.serial_number, "x")


def test_db_resolver(db_session: Session, tenants: TwoTenants, tmp_path: Path, db_url: str) -> None:
    cfg = enrollment_settings(tmp_path, db_url)
    server = add_server(db_session, tenants.a.id, name="web1", actor=ADMIN)
    old_serial = _enroll(db_session, cfg, tenants.a.id, server.id)
    new_serial = _enroll(db_session, cfg, tenants.a.id, server.id)  # re-enroll

    resolver = DbResolver(_factory(db_session), ttl_s=0)

    async def check() -> None:
        ident = await resolver.resolve(new_serial)
        assert ident is not None
        assert (ident.tenant_id, ident.server_id) == (tenants.a.id, server.id)
        assert await resolver.resolve(old_serial) is None
        assert await resolver.resolve("deadbeef") is None
        revoke_server(db_session, tenants.a.id, server.id, actor=ADMIN, reason="test")
        assert await resolver.resolve(new_serial) is None

    asyncio.run(check())


def test_db_resolver_caches(
    db_session: Session, tenants: TwoTenants, tmp_path: Path, db_url: str
) -> None:
    cfg = enrollment_settings(tmp_path, db_url)
    server = add_server(db_session, tenants.a.id, name="web1", actor=ADMIN)
    serial = _enroll(db_session, cfg, tenants.a.id, server.id)
    resolver = DbResolver(_factory(db_session), ttl_s=3600)

    async def check() -> None:
        assert await resolver.resolve(serial) is not None
        revoke_server(db_session, tenants.a.id, server.id, actor=ADMIN, reason="test")
        # Within the TTL the cached answer is used; a revocation lands within ttl_s.
        assert await resolver.resolve(serial) is not None

    asyncio.run(check())
