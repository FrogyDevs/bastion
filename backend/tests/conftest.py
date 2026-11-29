from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.repositories import TenantStore
from app.enrich import store as enrich_store
from app.models import Tenant
from tests.db import migrated_engine, temporary_database

# An unreachable placeholder; tests that need a real DB use TEST_DATABASE_URL.
UNREACHABLE_DB = "postgresql://bastion:placeholder-pw@127.0.0.1:1/bastion"


@pytest.fixture(autouse=True)
def _no_enrichment_data() -> Iterator[None]:
    """Tests never read the host's enrichment data; those that need some install it."""
    enrich_store.use(enrich_store.EnrichmentDB.empty())
    yield
    enrich_store.use(None)


@pytest.fixture
def settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[Settings]:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", UNREACHABLE_DB)
    get_settings.cache_clear()
    yield get_settings()
    get_settings.cache_clear()


# --- real database fixtures ---------------------------------------------------


@pytest.fixture(scope="session")
def db_url() -> Iterator[str]:
    with temporary_database() as url:
        yield url


@pytest.fixture(scope="session")
def engine(db_url: str) -> Iterator[Engine]:
    eng = migrated_engine(db_url)
    yield eng
    eng.dispose()


@pytest.fixture
def db_session(engine: Engine) -> Iterator[Session]:
    """A session whose work is rolled back after each test."""
    with engine.connect() as conn:
        trans = conn.begin()
        session = Session(bind=conn, join_transaction_mode="create_savepoint")
        try:
            yield session
        finally:
            session.close()
            trans.rollback()


@dataclass(frozen=True)
class TwoTenants:
    a: Tenant
    b: Tenant


@pytest.fixture
def tenants(db_session: Session) -> TwoTenants:
    store = TenantStore(db_session)
    return TwoTenants(
        a=store.create(name="Alpha AG", slug="alpha"),
        b=store.create(name="Beta GmbH", slug="beta"),
    )
