"""Migrations apply, roll back and re-apply cleanly, and match the models."""

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import inspect

from app.core.db import make_engine
from app.models import Base
from tests.db import alembic, temporary_database

CORE_TABLES = {
    "alerts",
    "events",
    "raw_events",
    "tenants",
    "users",
    "settings",
    "audit_log",
    "servers",
    "enrollment_tokens",
    "pki_authorities",
}


def _tables(url: str) -> set[str]:
    engine = make_engine(url)
    try:
        return set(inspect(engine).get_table_names()) - {"alembic_version"}
    finally:
        engine.dispose()


def test_upgrade_downgrade_upgrade() -> None:
    with temporary_database() as url:
        engine = make_engine(url)
        try:
            alembic(engine, "upgrade", "head")
            assert _tables(url) >= CORE_TABLES

            alembic(engine, "downgrade", "base")
            assert _tables(url) == set()

            alembic(engine, "upgrade", "head")
            assert _tables(url) >= CORE_TABLES
        finally:
            engine.dispose()


def test_models_match_migrations() -> None:
    with temporary_database() as url:
        engine = make_engine(url)
        try:
            alembic(engine, "upgrade", "head")
            with engine.connect() as conn:
                diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
            assert diff == [], f"models and migrations differ: {diff}"
        finally:
            engine.dispose()
