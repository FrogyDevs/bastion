"""Readiness checks for dependencies."""

from __future__ import annotations

import logging

import psycopg

from app.core.config import Settings

log = logging.getLogger(__name__)


def database_ready(settings: Settings, timeout_s: int = 2) -> bool:
    """Return True if a `SELECT 1` against the database succeeds."""
    try:
        with (
            psycopg.connect(
                settings.database_url.get_secret_value(), connect_timeout=timeout_s
            ) as conn,
            conn.cursor() as cur,
        ):
            cur.execute("SELECT 1")
            return cur.fetchone() == (1,)
    except psycopg.Error as exc:
        # Log the error class only: driver messages can echo connection details.
        log.warning("database not ready", extra={"error": type(exc).__name__})
        return False
