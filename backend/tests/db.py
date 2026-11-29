"""Helpers for tests that need a real PostgreSQL (TEST_DATABASE_URL)."""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import make_url

from app.core.db import make_engine, sqlalchemy_url

BACKEND_DIR = Path(__file__).resolve().parent.parent


def admin_url() -> str:
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        if os.environ.get("REQUIRE_DB_TESTS") == "1":
            pytest.fail("TEST_DATABASE_URL is not set but REQUIRE_DB_TESTS=1")
        pytest.skip("TEST_DATABASE_URL not set (run scripts/test-db.sh up)")
    return url


@contextmanager
def temporary_database() -> Iterator[str]:
    """Create an empty database for one test session; drop it afterwards."""
    base = make_url(sqlalchemy_url(admin_url()))
    name = f"bastion_test_{uuid.uuid4().hex[:12]}"
    admin = create_engine(base, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    try:
        yield base.set(database=name).render_as_string(hide_password=False)
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def alembic(engine: Engine, *args: str) -> None:
    """Run an alembic command (e.g. "upgrade", "head") against `engine`."""
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    cfg.attributes["skip_logging"] = True
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        getattr(command, args[0])(cfg, *args[1:])


def migrated_engine(url: str) -> Engine:
    engine = make_engine(url)
    alembic(engine, "upgrade", "head")
    return engine
