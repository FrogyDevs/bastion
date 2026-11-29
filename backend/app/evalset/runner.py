"""Run the dataset through the real pipeline in a scratch database (WP-17).

Every scenario runs in its own tenant inside one transaction that is rolled
back, in a database created for this run and dropped afterwards. Nothing is
written to the database the product uses.
"""

from __future__ import annotations

import importlib
import time
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from app.core.db import make_engine, sqlalchemy_url
from app.core.tenancy import TENANT_OPTION
from app.evalset.replay import replay
from app.evalset.schema import Scenario
from app.evalset.score import Outcome, SeenIncident
from app.models import Incident
from app.triage.base import Triager

BACKEND_DIR = Path(__file__).resolve().parents[2]
BUILTIN_TRIAGERS = {"rules": "app.triage.rules:RuleBasedTriager"}


def load_triager(spec: str) -> Triager:
    """`rules`, or `package.module:ClassName` for any class implementing `Triager`."""
    target = BUILTIN_TRIAGERS.get(spec, spec)
    module_name, sep, class_name = target.partition(":")
    if not sep or not module_name or not class_name.isidentifier():
        raise ValueError(f"triager must be 'rules' or 'module:Class', got {spec!r}")
    cls = getattr(importlib.import_module(module_name), class_name)
    triager = cls()
    for attr in ("name", "version", "triage"):
        if not hasattr(triager, attr):
            raise TypeError(f"{target} is not a Triager (missing {attr})")
    return triager  # type: ignore[no-any-return]


@contextmanager
def scratch_database(admin_url: str) -> Iterator[Engine]:
    """A fresh, migrated database for one eval run; dropped afterwards."""
    base = make_url(sqlalchemy_url(admin_url))
    name = f"bastion_eval_{uuid.uuid4().hex[:12]}"
    admin = create_engine(base, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    engine = make_engine(base.set(database=name).render_as_string(hide_password=False))
    try:
        cfg = Config(str(BACKEND_DIR / "alembic.ini"))
        cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
        cfg.attributes["skip_logging"] = True
        with engine.begin() as conn:
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "head")
        yield engine
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def run_scenario(
    session: Session,
    scenario: Scenario,
    triager: Triager,
    rule_overrides: Mapping[str, Mapping[str, Any]] | None = None,
) -> Outcome:
    started = time.perf_counter()
    result = replay(session, scenario, triager=triager, rule_overrides=rule_overrides)
    seconds = time.perf_counter() - started
    incidents = session.scalars(
        select(Incident), execution_options={TENANT_OPTION: result.tenant_id}
    ).all()
    seen = tuple(
        SeenIncident(
            rules=frozenset((i.entities or {}).get("rules") or []),
            severity=(i.triage or {}).get("severity"),
            playbook=(i.triage or {}).get("suggested_playbook"),
        )
        for i in incidents
    )
    return Outcome(scenario, frozenset(result.rules), seen, seconds)


def run_all(
    engine: Engine,
    scenarios: Sequence[Scenario],
    triager: Triager,
    rule_overrides: Mapping[str, Mapping[str, Any]] | None = None,
) -> list[Outcome]:
    factory = sessionmaker(engine)
    out = []
    for s in scenarios:
        with factory() as session:
            try:
                out.append(run_scenario(session, s, triager, rule_overrides))
            finally:
                session.rollback()
    return out
